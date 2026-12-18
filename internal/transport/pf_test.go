package transport

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func TestRenderPFConf(t *testing.T) {
	t.Parallel()
	conf := RenderPFConf("")
	assert.Contains(t, conf, `scrub-anchor "com.apple/*"`)
	assert.Contains(t, conf, `nat-anchor "com.apple/*"`)
	assert.Contains(t, conf, `nat-anchor "com.apple.internet-sharing/*"`)
	assert.Contains(t, conf, `rdr-anchor "io.berth"`)
	assert.Contains(t, conf, `anchor "io.berth"`)
	assert.Contains(t, conf, `load anchor "io.berth" from "/etc/pf.anchors/io.berth"`)
	assert.Less(t, strings.Index(conf, "\nrdr-anchor \"io.berth\""), strings.Index(conf, "\nrdr-anchor \"com.apple/*\""))
	assert.Less(t, strings.Index(conf, "\nanchor \"io.berth\""), strings.Index(conf, "\nanchor \"com.apple/*\""))
	require.NoError(t, ValidateRootPFRules(conf, conf))
}

func TestRenderPFAnchor(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)

	t.Run("pre-lease mode uses (self) and never (bridge100)", func(t *testing.T) {
		t.Parallel()
		rules, err := RenderPFAnchor(spec, PFAnchorState{})
		require.NoError(t, err)
		assert.Contains(t, rules, "pass in quick on bridge100 inet proto udp from any port 68 to any port 67")
		assert.Contains(t, rules, "pass out quick on bridge100 inet proto udp from (self) port 67 to any port 68")
		assert.Contains(t, rules, "pass in quick on bridge100 inet proto { udp, tcp } from any to (self) port 53 keep state")
		assert.Contains(t, rules, "block drop in quick on bridge100 from any to (self)")
		assert.Contains(t, rules, "block drop in quick on bridge100 inet6 all")
		assert.NotContains(t, rules, "(bridge100)")
		assert.NotContains(t, rules, "rdr pass")
		assert.NotContains(t, rules, "utun")
		require.NoError(t, ValidatePFAnchorRules(rules, PFReadyPreLeaseOnly))
		require.NoError(t, ValidatePFAnchorRules(rules, PFReadyAny))
		// bootpc/bootps service names from pfctl -sr must also satisfy pre-lease validation.
		namedDHCP := strings.ReplaceAll(strings.ReplaceAll(rules, "port 68", "port = bootpc"), "port 67", "port = bootps")
		require.NoError(t, ValidatePFAnchorRules(namedDHCP, PFReadyPreLeaseOnly))
	})

	t.Run("active mode closed omits external WG rdr and pass", func(t *testing.T) {
		t.Parallel()
		state := PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
			OperatorUtun: "utun7",
			IngressOpen:  false,
			IPForwarding: true,
		}
		rules, err := RenderPFAnchor(spec, state)
		require.NoError(t, err)
		assert.NotContains(t, rules, "rdr pass on en0")
		assert.NotContains(t, rules, "pass out quick on bridge100 inet proto udp")
		assert.Contains(t, rules, "block drop out quick on bridge100 inet proto udp from ! (self) to 192.168.64.0/24 port 51820")
		assert.Contains(t, rules, "block drop in quick on en0 inet from any to 192.168.64.0/24")
		assert.Contains(t, rules, "pass out quick on utun7 all keep state")
		assert.Contains(t, rules, "block drop in quick on utun7 all")
		require.NoError(t, ValidatePFAnchorRules(rules, PFReadyAny))
		require.Error(t, ValidatePFAnchorRules(rules, PFReadyPreLeaseOnly))
		require.Error(t, ValidatePFAnchorRules("block drop in quick on bridge100 inet6 all", PFReadyAny))
		// Ordering violation: DNS pass placed AFTER block -> (self) must be rejected.
		require.Error(t, ValidatePFAnchorRules(strings.Join([]string{
			"block drop out quick on bridge100 inet proto udp from ! (self) to any port 51820",
			"block drop in quick on bridge100 from any to (self)",
			"pass in quick on bridge100 inet proto udp from any port 68 to any port 67",
			"pass in quick on bridge100 inet proto udp from any to (self) port 53 keep state",
			"block drop in quick on bridge100 inet6 all",
			"block drop in quick on bridge100 inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 }",
			"block drop in quick on bridge100 inet proto udp from any port 51820 to any",
		}, "\n"), PFReadyAny))
		// Active DNS targeting arbitrary 'any' or external IP outside subnet must be rejected.
		require.Error(t, ValidatePFAnchorRules(strings.Join([]string{
			"block drop out quick on bridge100 inet proto udp from ! (self) to 192.168.64.0/24 port 51820",
			"pass in quick on bridge100 inet proto udp from 192.168.64.0/24 to 8.8.8.8 port = 53 keep state",
			"block drop in quick on bridge100 from any to (self)",
			"block drop in quick on bridge100 inet6 all",
			"block drop in quick on bridge100 inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 }",
			"block drop in quick on bridge100 inet proto udp from any port 51820 to any",
		}, "\n"), PFReadyAny))
		// Pre-lease with unexpected external WG pass must be rejected.
		require.Error(t, ValidatePFAnchorRules(strings.Join([]string{
			"pass out quick on bridge100 inet proto udp from any to 192.168.64.5 port 51820 keep state",
			"block drop out quick on bridge100 inet proto udp from ! (self) to any port 51820",
			"pass in quick on bridge100 inet proto udp from any port 68 to any port 67",
			"pass in quick on bridge100 inet proto udp from any to (self) port 53 keep state",
			"block drop in quick on bridge100 from any to (self)",
			"block drop in quick on bridge100 inet6 all",
			"block drop in quick on bridge100 inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, 224.0.0.0/4 }",
			"block drop in quick on bridge100 inet proto udp from any port 51820 to any",
		}, "\n"), PFReadyPreLeaseOnly))
	})

	t.Run("real Darwin pfctl -o none -vnf - output satisfies ValidatePFAnchorRules", func(t *testing.T) {
		t.Parallel()
		if _, err := os.Stat(DefaultPFctlBin); err != nil {
			t.Skip("Darwin /sbin/pfctl not available")
		}
		preLease, err := RenderPFAnchor(spec, PFAnchorState{})
		require.NoError(t, err)
		activeClosed, err := RenderPFAnchor(spec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
			OperatorUtun: "utun7",
			IngressOpen:  false,
			IPForwarding: true,
		})
		require.NoError(t, err)
		activeOpen, err := RenderPFAnchor(spec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
			OperatorUtun: "utun7",
			IngressOpen:  true,
			IPForwarding: true,
		})
		require.NoError(t, err)

		for _, tc := range []struct {
			name  string
			rules string
			mode  PFReadyMode
		}{
			{name: "pre-lease", rules: preLease, mode: PFReadyPreLeaseOnly},
			{name: "active-closed", rules: activeClosed, mode: PFReadyAny},
			{name: "active-open", rules: activeOpen, mode: PFReadyAny},
		} {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cmd := exec.CommandContext(context.Background(), DefaultPFctlBin, "-o", "none", "-vnf", "-")
				cmd.Stdin = strings.NewReader(tc.rules)
				out, runErr := cmd.CombinedOutput()
				require.NoError(t, runErr, "pfctl -o none -vnf - failed:\n%s", string(out))
				assert.NotContains(t, string(out), "__automatic_")
				require.NoError(t, ValidatePFAnchorRules(string(out), tc.mode))
			})
		}
	})

	t.Run("active mode open requires IPForwarding", func(t *testing.T) {
		t.Parallel()
		base := PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
			IngressOpen:  true,
			IPForwarding: false,
		}
		closedByFwd, err := RenderPFAnchor(spec, base)
		require.NoError(t, err)
		assert.NotContains(t, closedByFwd, "rdr pass on en0")

		base.IPForwarding = true
		opened, err := RenderPFAnchor(spec, base)
		require.NoError(t, err)
		assert.Contains(t, opened, "rdr pass on en0 inet proto udp from 192.0.2.0/24 to (en0) port 51820 -> 192.168.64.5 port 51820")
		assert.Contains(t, opened, "pass out quick on bridge100 inet proto udp from 192.0.2.0/24 to 192.168.64.5 port 51820 keep state")
		assert.Less(t, strings.Index(opened, "rdr pass on en0"), strings.Index(opened, "pass out quick on bridge100"))
		assert.Less(t, strings.Index(opened, "pass out quick on bridge100"), strings.Index(opened, "block drop out quick on bridge100"))
	})

	t.Run("roaming-wg widens allowed WG source to any", func(t *testing.T) {
		t.Parallel()
		roamSpec := *spec
		roamSpec.Network.Profile = config.ProfileRoamingWG
		rules, err := RenderPFAnchor(&roamSpec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.5"),
			IngressOpen:  true,
			IPForwarding: true,
		})
		require.NoError(t, err)
		assert.Contains(t, rules, "rdr pass on en0 inet proto udp from any to (en0) port 51820 -> 192.168.64.5 port 51820")
	})

	t.Run("rejects invalid inputs", func(t *testing.T) {
		t.Parallel()
		_, err := RenderPFAnchor(nil, PFAnchorState{})
		require.Error(t, err)

		_, err = RenderPFAnchor(spec, PFAnchorState{OperatorUtun: "en0"})
		require.Error(t, err)

		// Overlapping bridge100 with vpnCIDR rejected.
		_, err = RenderPFAnchor(spec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("10.99.0.0/24"),
			VMNetGateway: netip.MustParseAddr("10.99.0.1"),
			VMIP:         netip.MustParseAddr("10.99.0.5"),
		})
		require.Error(t, err)

		// VMIP outside subnet or equal to gateway rejected.
		_, err = RenderPFAnchor(spec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.65.5"),
		})
		require.Error(t, err)

		_, err = RenderPFAnchor(spec, PFAnchorState{
			BridgeSubnet: netip.MustParsePrefix("192.168.64.0/24"),
			VMNetGateway: netip.MustParseAddr("192.168.64.1"),
			VMIP:         netip.MustParseAddr("192.168.64.1"),
		})
		require.Error(t, err)
	})
}

func TestCheckPFReadyAndWaitPFReady(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	preLease, err := RenderPFAnchor(spec, PFAnchorState{})
	require.NoError(t, err)

	tests := []struct {
		name    string
		infoOut string
		srOut   string
		snOut   string
		anchOut string
		mode    PFReadyMode
		wantErr string
	}{
		{
			name:    "all three conditions pass pre-lease",
			infoOut: samplePFEnabledOut,
			srOut:   sampleRootFilter,
			snOut:   sampleRootNAT,
			anchOut: preLease,
			mode:    PFReadyPreLeaseOnly,
		},
		{
			name:    "condition (a) pf disabled",
			infoOut: "Status: Disabled\n",
			srOut:   sampleRootFilter,
			snOut:   sampleRootNAT,
			anchOut: preLease,
			mode:    PFReadyAny,
			wantErr: "pf readiness (a)",
		},
		{
			name:    "condition (b) io.berth detached from root filter",
			infoOut: samplePFEnabledOut,
			srOut:   "anchor \"com.apple/*\" all\nanchor \"com.apple.internet-sharing/*\" all\n",
			snOut:   sampleRootNAT,
			anchOut: preLease,
			mode:    PFReadyAny,
			wantErr: "pf readiness (b)",
		},
		{
			name:    "condition (b) io.berth ordered after Apple anchor",
			infoOut: samplePFEnabledOut,
			srOut:   "anchor \"com.apple/*\" all\nanchor \"io.berth\" all\nanchor \"com.apple.internet-sharing/*\" all\n",
			snOut:   sampleRootNAT,
			anchOut: preLease,
			mode:    PFReadyAny,
			wantErr: "appears after",
		},
		{
			name:    "condition (b) missing internet-sharing nat-anchor",
			infoOut: samplePFEnabledOut,
			srOut:   sampleRootFilter,
			snOut:   "nat-anchor \"com.apple/*\"\nrdr-anchor \"io.berth\"\nrdr-anchor \"com.apple/*\"\nrdr-anchor \"com.apple.internet-sharing/*\"\n",
			anchOut: preLease,
			mode:    PFReadyAny,
			wantErr: "nat-anchor",
		},
		{
			name:    "condition (c) empty anchor",
			infoOut: samplePFEnabledOut,
			srOut:   sampleRootFilter,
			snOut:   sampleRootNAT,
			anchOut: "",
			mode:    PFReadyAny,
			wantErr: "pf readiness (c)",
		},
	}

	t.Run("command errors on each readiness query fail cleanly", func(t *testing.T) {
		t.Parallel()
		for _, failCmd := range []string{"-si", "-sr", "-sn", "-a io.berth -sr"} {
			fr := &fakeRunner{
				handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
					key := strings.Join(call.Args, " ")
					if key == failCmd {
						return CmdResult{}, errors.New("pfctl failed")
					}
					switch key {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-a io.berth -sr":
						return CmdResult{Stdout: []byte(preLease)}, nil
					}
					return CmdResult{}, nil
				},
			}
			err := CheckPFReady(context.Background(), fr, "", PFReadyAny)
			require.Error(t, err, "expected error when %s fails", failCmd)
		}
	})

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fr := &fakeRunner{
				handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(tc.infoOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(tc.srOut)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(tc.snOut)}, nil
					case "-a io.berth -sr":
						return CmdResult{Stdout: []byte(tc.anchOut)}, nil
					default:
						return CmdResult{}, errors.New("unexpected pfctl invocation")
					}
				},
			}
			err := CheckPFReady(context.Background(), fr, DefaultPFctlBin, tc.mode)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
		})
	}

	t.Run("WaitPFReady polls until ready and times out when stuck", func(t *testing.T) {
		t.Parallel()
		var attempts atomic.Int32
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if strings.Join(call.Args, " ") == "-si" {
					if attempts.Add(1) < 2 {
						return CmdResult{Stdout: []byte("Status: Disabled\n")}, nil
					}
					return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
				}
				switch strings.Join(call.Args, " ") {
				case "-sr":
					return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
				case "-sn":
					return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
				case "-a io.berth -sr":
					return CmdResult{Stdout: []byte(preLease)}, nil
				}
				return CmdResult{}, nil
			},
		}
		require.NoError(t, WaitPFReady(context.Background(), fr, DefaultPFctlBin, PFReadyAny, 5*time.Millisecond))
		assert.GreaterOrEqual(t, attempts.Load(), int32(2))

		// Timeout fails closed.
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		disabled := &fakeRunner{
			handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
				return CmdResult{Stdout: []byte("Status: Disabled\n")}, nil
			},
		}
		err := WaitPFReady(ctx, disabled, DefaultPFctlBin, PFReadyAny, 5*time.Millisecond)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "timed out")
	})
}

func TestKillPFStates4TuplesAndPreservesOperator(t *testing.T) {
	t.Parallel()
	statesOut := strings.Join([]string{
		"ALL udp 192.0.2.50:51820 (192.168.64.5:51820) <- 192.0.2.10:51820       MULTIPLE:MULTIPLE",
		"bridge100 udp 192.0.2.10:51820 -> 192.168.64.5:51820       MULTIPLE:MULTIPLE",
		"ALL udp 192.168.64.1:54321 -> 192.168.64.5:51820       MULTIPLE:MULTIPLE",
		"en0 tcp 192.0.2.99:443 -> 192.0.2.50:55555       ESTABLISHED:ESTABLISHED",
	}, "\n")

	bridgeSubnet := netip.MustParsePrefix("192.168.64.0/24")
	vmIP := netip.MustParseAddr("192.168.64.5")
	en0IP := netip.MustParseAddr("192.0.2.50")
	selfIPs := []netip.Addr{netip.MustParseAddr("192.168.64.1"), netip.MustParseAddr("10.99.0.254")}

	var killArgs [][]string
	fr := &fakeRunner{
		handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
			if strings.Join(call.Args, " ") == "-ss" {
				return CmdResult{Stdout: []byte(statesOut)}, nil
			}
			killArgs = append(killArgs, call.Args)
			return CmdResult{}, nil
		},
	}

	peers, err := KillPFStates(context.Background(), fr, DefaultPFctlBin, bridgeSubnet, vmIP, []netip.Addr{en0IP}, selfIPs)
	require.NoError(t, err)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.10")}, peers)

	wantTuples := [][]string{
		{"-k", "192.0.2.10", "-k", "192.0.2.50"},
		{"-k", "192.0.2.50", "-k", "192.0.2.10"},
		{"-k", "192.0.2.10", "-k", "192.168.64.5"},
		{"-k", "192.168.64.5", "-k", "192.0.2.10"},
	}
	assert.Equal(t, wantTuples, killArgs)
}

type fakeK8sHook struct {
	calls  int
	leases []LeaseTuple
	caPEMs []string
	err    error
}

func (h *fakeK8sHook) ReconcileLease(_ context.Context, _ *config.ClusterSpec, lease LeaseTuple, caPEM []byte) error {
	h.calls++
	h.leases = append(h.leases, lease)
	h.caPEMs = append(h.caPEMs, string(caPEM))
	return h.err
}

func TestPFSupervisorReconcileAndRun(t *testing.T) {
	t.Parallel()
	paths := isolatedPaths(t)
	spec := testClusterSpec(t)
	writeTestSpecFile(t, paths.ClusterSpec, spec)
	require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(testWGKey(t, 2)+"\n"), 0o644))

	rootAttached := false
	bridgeUp := false
	var pfEnableCalls int
	var pfReleaseToken atomic.Value
	var liveAnchorEmpty atomic.Bool
	var anchorReloadCalls atomic.Int32
	reloadCh := make(chan struct{}, 8)
	var wgSetCalls []recordedCmd
	fr := &fakeRunner{
		handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
			switch call.Name {
			case DefaultSysctlBin:
				return CmdResult{Stdout: []byte("1\n")}, nil
			case DefaultIfconfigBin:
				if !bridgeUp {
					return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
				}
				return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
			case DefaultPFctlBin:
				argStr := strings.Join(call.Args, " ")
				switch {
				case argStr == "-E":
					pfEnableCalls++
					return CmdResult{Stderr: []byte("pf enabled\nToken : 987654321\n")}, nil
				case strings.HasPrefix(argStr, "-X "):
					pfReleaseToken.Store(call.Args[1])
					return CmdResult{}, nil
				case argStr == "-si":
					return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
				case argStr == "-sr":
					if rootAttached {
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					}
					return CmdResult{Stdout: []byte("anchor \"com.apple/*\"\n")}, nil
				case argStr == "-sn":
					return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
				case argStr == "-a io.berth -sr":
					if liveAnchorEmpty.Load() {
						return CmdResult{Stdout: nil}, nil
					}
					data, _ := os.ReadFile(paths.PFAnchor)
					return CmdResult{Stdout: data}, nil
				case strings.HasPrefix(argStr, "-o none -a io.berth -f "):
					anchorReloadCalls.Add(1)
					select {
					case reloadCh <- struct{}{}:
					default:
					}
					return CmdResult{}, nil
				case strings.HasPrefix(argStr, "-o none -"):
					return CmdResult{}, nil
				default:
					return CmdResult{}, errors.New("unexpected pfctl invocation without -o none: " + argStr)
				}
			case DefaultWGBin:
				wgSetCalls = append(wgSetCalls, call)
				return CmdResult{}, nil
			}
			return CmdResult{}, nil
		},
	}

	hook := &fakeK8sHook{}
	sup := NewPFSupervisor(paths, fr, nil, hook)
	sup.TickInterval = 10 * time.Millisecond

	// Cycle 1: pre-lease mode (bridge100 absent), acquires own pfctl -E token and loads root with -o none.
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	assert.Equal(t, 1, pfEnableCalls)
	anchorData, err := os.ReadFile(paths.PFAnchor)
	require.NoError(t, err)
	assert.Contains(t, string(anchorData), "to (self) port 53")
	assert.Empty(t, wgSetCalls)
	assert.Equal(t, 0, hook.calls)

	// Cycle 2: bridge100 + lease + wg.utun active, k8s-api-ca.pem still absent (benign wait).
	rootAttached = true
	bridgeUp = true
	require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
	require.NoError(t, writeFileAtomic(paths.WGUtun, []byte("utun7\n"), 0o644))
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	assert.Equal(t, int32(1), anchorReloadCalls.Load())

	anchorData, err = os.ReadFile(paths.PFAnchor)
	require.NoError(t, err)
	assert.Contains(t, string(anchorData), "192.168.64.0/24")
	assert.Contains(t, string(anchorData), "pass out quick on utun7 all keep state")
	require.Len(t, wgSetCalls, 1)
	assert.Equal(t, []string{"set", "utun7", "peer", testWGKey(t, 2), "endpoint", "192.168.64.5:51820"}, wgSetCalls[0].Args)
	assert.Equal(t, 0, hook.calls)

	// Cycle 3: unchanged anchor with intact live kernel rules skips reload to preserve pfctl -v counters.
	require.NoError(t, writeFileAtomic(paths.K8sAPICA, []byte("CA-V1"), 0o600))
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	assert.Equal(t, int32(1), anchorReloadCalls.Load(), "unchanged anchor must skip redundant reload to preserve pfctl -v counters")
	assert.Equal(t, 1, hook.calls)
	assert.Equal(t, "CA-V1", hook.caPEMs[0])

	// Cycle 3b: out-of-band flushed live anchor triggers self-healing reload even when rendered bytes match.
	liveAnchorEmpty.Store(true)
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	assert.Equal(t, int32(2), anchorReloadCalls.Load(), "flushed live anchor must self-heal")
	liveAnchorEmpty.Store(false)

	// Cycle 4: CA digest change re-triggers K8s hook; guest key rotation re-applies wg set endpoint.
	require.NoError(t, writeFileAtomic(paths.K8sAPICA, []byte("CA-V2"), 0o600))
	require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(testWGKey(t, 9)+"\n"), 0o644))
	require.NoError(t, sup.ReconcileOnce(context.Background()))
	assert.Equal(t, 2, hook.calls)
	assert.Equal(t, "CA-V2", hook.caPEMs[1])
	require.Len(t, wgSetCalls, 2)
	assert.Equal(t, testWGKey(t, 9), wgSetCalls[1].Args[3])

	// Run loop detects file changes promptly at WatchInterval, logs tick errors, and cancels cleanly.
	for len(reloadCh) > 0 {
		<-reloadCh
	}
	hook.err = errors.New("k8s api temporarily unavailable")
	sup.TickInterval = 50 * time.Millisecond
	sup.WatchInterval = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		time.Sleep(15 * time.Millisecond)
		_ = writeFileAtomic(paths.IngressOpen, []byte("open\n"), 0o600)
		select {
		case <-reloadCh:
			cancel()
		case <-ctx.Done():
		}
	}()
	require.NoError(t, sup.Run(ctx))
	<-writerDone
	assert.GreaterOrEqual(t, anchorReloadCalls.Load(), int32(3), "prompt file watch must trigger immediate pf anchor reload on ingress.open change")
	assert.Equal(t, "987654321", pfReleaseToken.Load(), "PFSupervisor.Run exit must release pfctl -E token via pfctl -X")

	// Persisted cluster-spec.json with 0644 mode must be rejected by LoadPersisted.
	badModePaths := isolatedPaths(t)
	specBytes, err := spec.MarshalCanonicalJSON()
	require.NoError(t, err)
	require.NoError(t, writeFileAtomic(badModePaths.ClusterSpec, specBytes, 0o644))
	require.Error(t, NewPFSupervisor(badModePaths, fr, nil, nil).ReconcileOnce(context.Background()))

	// Nil runner defaults cleanly and missing root spec fails fast.
	defaultSup := NewPFSupervisor(isolatedPaths(t), nil, nil, nil)
	require.NotNil(t, defaultSup.Runner)
	require.Error(t, defaultSup.Run(context.Background()))
	require.Error(t, defaultSup.ReconcileOnce(context.Background()))

	// wg set error is logged gracefully without aborting host PF reconciliation.
	pathsErr := isolatedPaths(t)
	writeTestSpecFile(t, pathsErr.ClusterSpec, spec)
	require.NoError(t, writeFileAtomic(pathsErr.GuestWGPublicKey, []byte(testWGKey(t, 2)+"\n"), 0o644))
	require.NoError(t, writeFileAtomic(pathsErr.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
	require.NoError(t, writeFileAtomic(pathsErr.WGUtun, []byte("utun7\n"), 0o644))
	wgFailRunner := &fakeRunner{
		handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
			switch call.Name {
			case DefaultIfconfigBin:
				return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
			case DefaultPFctlBin:
				switch strings.Join(call.Args, " ") {
				case "-si":
					return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
				case "-sr":
					return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
				case "-sn":
					return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
				}
			case DefaultWGBin:
				return CmdResult{}, errors.New("wg set transient error")
			}
			return CmdResult{}, nil
		},
	}
	require.NoError(t, NewPFSupervisor(pathsErr, wgFailRunner, nil, nil).ReconcileOnce(context.Background()))
}
