package transport

import (
	"context"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func TestValidateWGKeyAndUtunName(t *testing.T) {
	t.Parallel()
	zeroKey := base64.StdEncoding.EncodeToString(make([]byte, 32))
	shortKey := base64.StdEncoding.EncodeToString([]byte{1, 2, 3})

	keyCases := []struct {
		name    string
		key     string
		wantErr bool
	}{
		{name: "valid key", key: testWGKey(t, 5), wantErr: false},
		{name: "empty", key: "", wantErr: true},
		{name: "whitespace", key: " " + testWGKey(t, 5), wantErr: true},
		{name: "bad base64", key: "not-valid-base64!!!", wantErr: true},
		{name: "wrong length", key: shortKey, wantErr: true},
		{name: "all zeros", key: zeroKey, wantErr: true},
	}
	for _, tc := range keyCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := ValidateWGKey(tc.key)
			if tc.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}

	require.NoError(t, ValidateUtunName("utun0"))
	require.NoError(t, ValidateUtunName("utun12"))
	require.Error(t, ValidateUtunName("en0"))
	require.Error(t, ValidateUtunName("utun"))
	require.Error(t, ValidateUtunName("utun1;id"))
}

func TestRenderHostAndGuestWGConf(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	hostPriv := testWGKey(t, 1)
	hostPub := testWGKey(t, 2)
	guestPriv := testWGKey(t, 3)
	guestPub := testWGKey(t, 4)

	t.Run("host wg conf omits Endpoint when VM IP absent and sets it when present", func(t *testing.T) {
		t.Parallel()
		noEP, err := RenderHostWGConf(spec, hostPriv, guestPub, netip.Addr{})
		require.NoError(t, err)
		assert.Contains(t, noEP, "PrivateKey = "+hostPriv)
		assert.Contains(t, noEP, "PublicKey = "+guestPub)
		assert.Contains(t, noEP, "AllowedIPs = 10.99.0.1/32, 10.99.1.0/24")
		assert.Contains(t, noEP, "PersistentKeepalive = 25")
		assert.NotContains(t, noEP, "Endpoint =")

		withEP, err := RenderHostWGConf(spec, hostPriv, guestPub, netip.MustParseAddr("192.168.64.5"))
		require.NoError(t, err)
		assert.Contains(t, withEP, "Endpoint = 192.168.64.5:51820")

		_, err = RenderHostWGConf(spec, hostPriv, guestPub, netip.MustParseAddr("fe80::1"))
		require.Error(t, err)
		_, err = RenderHostWGConf(nil, hostPriv, guestPub, netip.Addr{})
		require.Error(t, err)
	})

	t.Run("guest wg0 conf enforces .254-only when ingress closed and includes peers when open", func(t *testing.T) {
		t.Parallel()
		closedConf, err := RenderGuestWGConf(spec, guestPriv, hostPub, false)
		require.NoError(t, err)
		assert.Contains(t, closedConf, "Address = 10.99.0.1/24")
		assert.Contains(t, closedConf, "ListenPort = 51820")
		assert.Contains(t, closedConf, "MTU = 1420")
		assert.Contains(t, closedConf, "AllowedIPs = 10.99.0.254/32")
		assert.NotContains(t, closedConf, spec.Network.Peers[0].PublicKey)

		openConf, err := RenderGuestWGConf(spec, guestPriv, hostPub, true)
		require.NoError(t, err)
		assert.Contains(t, openConf, "AllowedIPs = 10.99.0.254/32")
		assert.Contains(t, openConf, "PublicKey = "+spec.Network.Peers[0].PublicKey)
		assert.Contains(t, openConf, "AllowedIPs = 10.99.0.10/32")

		roamSpec := *spec
		roamSpec.Network.Profile = config.ProfileRoamingWG
		roamConf, err := RenderGuestWGConf(&roamSpec, guestPriv, hostPub, false)
		require.NoError(t, err)
		assert.Contains(t, roamConf, "MTU = 1280")
	})

	t.Run("peer replace payload and expected peers match ingress state", func(t *testing.T) {
		t.Parallel()
		closedPayload, err := RenderGuestPeerReplacePayload(spec, hostPub, false)
		require.NoError(t, err)
		assert.Equal(t, hostPub+" 10.99.0.254/32\n", closedPayload)

		openPayload, err := RenderGuestPeerReplacePayload(spec, hostPub, true)
		require.NoError(t, err)
		assert.Contains(t, openPayload, hostPub+" 10.99.0.254/32\n")
		assert.Contains(t, openPayload, spec.Network.Peers[0].PublicKey+" 10.99.0.10/32\n")

		expClosed, err := ExpectedWGPeers(spec, hostPub, false)
		require.NoError(t, err)
		assert.Len(t, expClosed, 1)

		expOpen, err := ExpectedWGPeers(spec, hostPub, true)
		require.NoError(t, err)
		assert.Len(t, expOpen, 2)

		// Negative checks for RenderGuestPeerReplacePayload and ExpectedWGPeers.
		_, err = RenderGuestPeerReplacePayload(nil, hostPub, false)
		require.Error(t, err)
		_, err = RenderGuestPeerReplacePayload(spec, "bad-key", false)
		require.Error(t, err)
		badSpec := *spec
		badSpec.APIVersion = "bad/v1"
		_, err = RenderGuestPeerReplacePayload(&badSpec, hostPub, false)
		require.Error(t, err)

		_, err = ExpectedWGPeers(nil, hostPub, false)
		require.Error(t, err)
		_, err = ExpectedWGPeers(spec, "bad-key", false)
		require.Error(t, err)
		_, err = ExpectedWGPeers(&badSpec, hostPub, false)
		require.Error(t, err)
		// Duplicate key collision between host operator key and enrolled peer key rejected.
		dupSpec := *spec
		dupSpec.Network.Peers = []config.PeerSpec{
			{Name: "dup", PublicKey: hostPub, Address: "10.99.0.10/32"},
		}
		_, err = ExpectedWGPeers(&dupSpec, hostPub, true)
		require.Error(t, err)
	})
}

func TestParseAndVerifyWGDump(t *testing.T) {
	t.Parallel()
	ifacePub := testWGKey(t, 1)
	hostPub := testWGKey(t, 2)
	peerPub := testWGKey(t, 3)

	raw := buildWGDump(ifacePub, [2]string{hostPub, "10.99.0.254/32"}, [2]string{peerPub, "10.99.0.10/32"})
	dump, err := ParseWGDump(raw)
	require.NoError(t, err)
	assert.Equal(t, ifacePub, dump.PublicKey)
	assert.Equal(t, 51820, dump.ListenPort)
	require.Len(t, dump.Peers, 2)

	t.Run("exact peer match succeeds", func(t *testing.T) {
		t.Parallel()
		err := VerifyWGDump(dump, map[string][]string{
			hostPub: {"10.99.0.254/32"},
			peerPub: {"10.99.0.10/32"},
		})
		require.NoError(t, err)
	})

	t.Run("mismatch failure modes rejected", func(t *testing.T) {
		t.Parallel()
		require.Error(t, VerifyWGDump(nil, nil))
		// Extra unexpected peer (e.g. rogue peer persisted after ingress close).
		err := VerifyWGDump(dump, map[string][]string{hostPub: {"10.99.0.254/32"}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unexpected peer")
		// Missing expected peer.
		err = VerifyWGDump(dump, map[string][]string{
			hostPub:         {"10.99.0.254/32"},
			peerPub:         {"10.99.0.10/32"},
			testWGKey(t, 9): {"10.99.0.11/32"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing expected peer")
		// Widened AllowedIPs.
		err = VerifyWGDump(dump, map[string][]string{
			hostPub: {"10.99.0.254/32"},
			peerPub: {"10.99.0.0/24"},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "AllowedIPs mismatch")
	})

	t.Run("malformed dumps rejected", func(t *testing.T) {
		t.Parallel()
		badDumps := []string{
			"",
			"only-two\tfields\n",
			"(hidden)\tbad-key\t51820\toff\n",
			"(hidden)\t" + ifacePub + "\t99999\toff\n",
			"(hidden)\t" + ifacePub + "\t51820\toff\nshort-peer-line\n",
			"(hidden)\t" + ifacePub + "\t51820\toff\n" + hostPub + "\t(none)\t(none)\t10.99.0.254/32\tbad\t0\t0\t25\n",
		}
		for _, bad := range badDumps {
			_, err := ParseWGDump(bad)
			require.Error(t, err)
		}
	})
}

func TestWGSupervisorRunLifecycle(t *testing.T) {
	t.Parallel()
	spec := testClusterSpec(t)
	hostPriv := testWGKey(t, 1)
	hostPub := testWGKey(t, 2)
	guestPub := testWGKey(t, 3)
	preLease, err := RenderPFAnchor(spec, PFAnchorState{})
	require.NoError(t, err)

	t.Run("happy path with delayed UAPI, route setup, atomic publish, and clean cancel teardown", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600))
		require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(guestPub+"\n"), 0o644))
		// Seed stale utun markers that must be unlinked before start.
		require.NoError(t, writeFileAtomic(paths.WGUtunRaw, []byte("utun99\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.WGUtun, []byte("utun99\n"), 0o644))

		var wgShowCount atomic.Int32
		var setconfStdin string
		var ifconfigArgs []string
		var routeCalls [][]string
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-a io.berth -sr":
						return CmdResult{Stdout: []byte(preLease)}, nil
					}
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == BridgeInterface {
						return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
					}
					ifconfigArgs = call.Args
					return CmdResult{}, nil
				case DefaultRouteBin:
					routeCalls = append(routeCalls, call.Args)
					return CmdResult{}, nil
				case DefaultWGBin:
					switch {
					case len(call.Args) == 2 && call.Args[0] == "show":
						if wgShowCount.Add(1) < 2 {
							return CmdResult{}, errors.New("UAPI socket not ready")
						}
						return CmdResult{Stdout: []byte("interface: utun7\n")}, nil
					case len(call.Args) == 3 && call.Args[0] == "setconf":
						setconfStdin = call.Stdin
						return CmdResult{}, nil
					case len(call.Args) == 3 && call.Args[0] == "show" && call.Args[2] == "dump":
						go func() {
							time.Sleep(15 * time.Millisecond)
							cancel()
						}()
						return CmdResult{Stdout: []byte(buildWGDump(hostPub, [2]string{guestPub, "10.99.0.1/32,10.99.1.0/24"}))}, nil
					}
				}
				return CmdResult{}, nil
			},
		}

		proc := newFakeProcess()
		starter := &fakeStarter{
			startFn: func(_ context.Context, cmd CmdSpec) (Process, error) {
				assert.Equal(t, []string{"-f", "utun"}, cmd.Args)
				assert.Contains(t, cmd.Env, "WG_TUN_NAME_FILE="+paths.WGUtunRaw)
				go func() {
					time.Sleep(5 * time.Millisecond)
					_ = writeFileAtomic(paths.WGUtunRaw, []byte("utun7\n"), 0o644)
				}()
				return proc, nil
			},
		}

		sup := NewWGSupervisor(paths, fr, starter, nil)
		sup.PollInterval = 5 * time.Millisecond
		sup.PFReadyTimeout = time.Second
		sup.UAPITimeout = time.Second

		require.NoError(t, sup.Run(ctx))
		assert.Contains(t, setconfStdin, "PersistentKeepalive = 25")
		assert.NotContains(t, setconfStdin, "Endpoint =")
		assert.Equal(t, []string{"utun7", "inet", "10.99.0.254/32", "10.99.0.254", "mtu", "1420", "up"}, ifconfigArgs)
		// Stale route deletes + adds + teardown deletes.
		assert.GreaterOrEqual(t, len(routeCalls), 6)
		// Published utun file cleaned up on cancel.
		_, statErr := os.Stat(paths.WGUtun)
		assert.True(t, os.IsNotExist(statErr))
	})

	t.Run("fails closed on PF readiness timeout", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600))
		require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(guestPub+"\n"), 0o644))

		fr := &fakeRunner{
			handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
				return CmdResult{Stdout: []byte("Status: Disabled\n")}, nil
			},
		}
		started := false
		starter := &fakeStarter{
			startFn: func(_ context.Context, _ CmdSpec) (Process, error) {
				started = true
				return newFakeProcess(), nil
			},
		}
		sup := NewWGSupervisor(paths, fr, starter, nil)
		sup.PollInterval = 5 * time.Millisecond
		sup.PFReadyTimeout = 20 * time.Millisecond

		err := sup.Run(context.Background())
		require.Error(t, err)
		assert.False(t, started, "wireguard-go must never start before PF is ready")
	})

	t.Run("handles unexpected early exit before UAPI ready", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600))
		require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(guestPub+"\n"), 0o644))

		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultPFctlBin {
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-a io.berth -sr":
						return CmdResult{Stdout: []byte(preLease)}, nil
					}
				}
				return CmdResult{}, nil
			},
		}
		proc := newFakeProcess()
		proc.waitCh <- errors.New("boom")
		starter := &fakeStarter{
			startFn: func(_ context.Context, _ CmdSpec) (Process, error) { return proc, nil },
		}
		sup := NewWGSupervisor(paths, fr, starter, nil)
		sup.PollInterval = 5 * time.Millisecond
		sup.UAPITimeout = time.Second

		err := sup.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exited before UAPI ready")
	})

	t.Run("warm restart with live bridge100 lease sets Endpoint and detects unexpected post-start exit", func(t *testing.T) {
		t.Parallel()
		defaultSup := NewWGSupervisor(isolatedPaths(t), nil, nil, nil)
		require.NotNil(t, defaultSup.Runner)
		require.NotNil(t, defaultSup.Starter)
		require.Error(t, defaultSup.Run(context.Background()))

		paths := isolatedPaths(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600))
		require.NoError(t, writeFileAtomic(paths.GuestWGPublicKey, []byte(guestPub+"\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))

		var setconfStdin string
		proc := newFakeProcess()
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-a io.berth -sr":
						return CmdResult{Stdout: []byte(preLease)}, nil
					}
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == BridgeInterface {
						return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
					}
					return CmdResult{}, nil
				case DefaultWGBin:
					if len(call.Args) == 3 && call.Args[0] == "setconf" {
						setconfStdin = call.Stdin
					}
					if len(call.Args) == 3 && call.Args[0] == "show" && call.Args[2] == "dump" {
						go func() {
							time.Sleep(10 * time.Millisecond)
							proc.waitCh <- errors.New("crashed")
						}()
						return CmdResult{Stdout: []byte(buildWGDump(hostPub, [2]string{guestPub, "10.99.0.1/32,10.99.1.0/24"}))}, nil
					}
					return CmdResult{}, nil
				}
				return CmdResult{}, nil
			},
		}
		starter := &fakeStarter{
			startFn: func(_ context.Context, _ CmdSpec) (Process, error) {
				_ = writeFileAtomic(paths.WGUtunRaw, []byte("utun8\n"), 0o644)
				return proc, nil
			},
		}
		sup := NewWGSupervisor(paths, fr, starter, nil)
		sup.PollInterval = 5 * time.Millisecond
		err := sup.Run(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "exited unexpectedly")
		assert.Contains(t, setconfStdin, "Endpoint = 192.168.64.5:51820")
	})
}
