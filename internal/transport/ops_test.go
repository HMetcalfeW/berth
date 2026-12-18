package transport

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"berth.io/berth/internal/config"
)

func TestOCIValidators(t *testing.T) {
	t.Parallel()
	validDigest := "sha256:" + strings.Repeat("a", 64)

	t.Run("ValidateOCIDigest", func(t *testing.T) {
		t.Parallel()
		got, err := ValidateOCIDigest(validDigest)
		require.NoError(t, err)
		assert.Equal(t, validDigest, got)

		got, err = ValidateOCIDigest("@" + validDigest)
		require.NoError(t, err)
		assert.Equal(t, validDigest, got)

		for _, bad := range []string{
			"",
			"sha256:" + strings.Repeat("A", 64),
			"sha256:short",
			"md5:" + strings.Repeat("a", 32),
			validDigest + ";id",
		} {
			_, err := ValidateOCIDigest(bad)
			require.Error(t, err, "expected error for %q", bad)
		}
	})

	t.Run("ValidateOCITagRef", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			raw     string
			want    string
			wantErr bool
		}{
			{raw: "alpine:3.20", want: "docker.io/library/alpine:3.20"},
			{raw: "org/app:dev", want: "docker.io/org/app:dev"},
			{raw: "localhost/org/app:dev", want: "localhost/org/app:dev"},
			{raw: "registry.example.test:5000/org/app:v1.2.3", want: "registry.example.test:5000/org/app:v1.2.3"},
			{raw: "ghcr.io/org/app:v1", want: "ghcr.io/org/app:v1"},
			{raw: "org/app", wantErr: true},
			{raw: "registry.example.test:5000/org/app", wantErr: true},
			{raw: "org/app@" + validDigest, wantErr: true},
			{raw: "org/app:dev;id", wantErr: true},
			{raw: "org/app:$(whoami)", wantErr: true},
			{raw: "../escape/app:dev", wantErr: true},
			{raw: "Upper/app:dev", wantErr: true},
			{raw: "registry.example.test:99999/org/app:v1", wantErr: true},
		}
		for _, tc := range cases {
			got, err := ValidateOCITagRef(tc.raw)
			if tc.wantErr {
				require.Error(t, err, "expected error for %q", tc.raw)
				continue
			}
			require.NoError(t, err, "unexpected error for %q", tc.raw)
			assert.Equal(t, tc.want, got)
		}
	})

	t.Run("ValidateOCIDigestRef", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			raw     string
			want    string
			wantErr bool
		}{
			{raw: "alpine@" + validDigest, want: "docker.io/library/alpine@" + validDigest},
			{raw: "org/app@" + validDigest, want: "docker.io/org/app@" + validDigest},
			{raw: "ghcr.io/org/app:v1@" + validDigest, want: "ghcr.io/org/app@" + validDigest},
			{raw: "registry.example.test:5000/org/app@" + validDigest, want: "registry.example.test:5000/org/app@" + validDigest},
			{raw: "ghcr.io/org/app:v1", wantErr: true},
			{raw: "ghcr.io/org/app@" + validDigest + "@extra", wantErr: true},
			{raw: "ghcr.io/org/app@sha256:bad", wantErr: true},
			{raw: "ghcr.io/org/app|id@" + validDigest, wantErr: true},
		}
		for _, tc := range cases {
			got, err := ValidateOCIDigestRef(tc.raw)
			if tc.wantErr {
				require.Error(t, err, "expected error for %q", tc.raw)
				continue
			}
			require.NoError(t, err, "unexpected error for %q", tc.raw)
			assert.Equal(t, tc.want, got)
		}
	})
}

func TestControllerSpecSync(t *testing.T) {
	t.Parallel()
	hostPub := testWGKey(t, 2)
	guestPub := testWGKey(t, 3)

	t.Run("persists spec and keeps guest wg0 .254-only while ingress.open is absent", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		srcSpec := filepath.Join(t.TempDir(), "input-spec.json")
		writeTestSpecFile(t, srcSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
		require.NoError(t, writeFileAtomic(paths.WGUtun, []byte("utun7\n"), 0o644))

		var wgReplaceStdin string
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultIfconfigBin:
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultSysctlBin:
					return CmdResult{Stdout: []byte("1\n")}, nil
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					}
					return CmdResult{}, nil
				case DefaultSSHBin:
					wgReplaceStdin = call.Stdin
					return CmdResult{Stdout: []byte(buildWGDump(guestPub, [2]string{hostPub, "10.99.0.254/32"}))}, nil
				}
				return CmdResult{}, nil
			},
		}

		ctrl := NewController(paths, fr, nil)
		require.NoError(t, ctrl.SpecSync(context.Background(), srcSpec))
		// Desired peer persisted in root cluster-spec.json...
		saved, err := config.LoadFile(paths.ClusterSpec)
		require.NoError(t, err)
		require.Len(t, saved.Network.Peers, 1)
		// ...but effective guest wg0 payload stayed strictly .254-only!
		assert.Equal(t, hostPub+" 10.99.0.254/32\n", wgReplaceStdin)
	})

	t.Run("rejects spec overlapping live bridge100 subnet", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		spec.Network.LANCIDR = "192.168.64.0/24"
		srcSpec := filepath.Join(t.TempDir(), "overlap-spec.json")
		writeTestSpecFile(t, srcSpec, spec)

		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultIfconfigBin {
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				}
				return CmdResult{}, nil
			},
		}
		ctrl := NewController(paths, fr, nil)
		err := ctrl.SpecSync(context.Background(), srcSpec)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bridge100 disjointness")
		assert.False(t, fileExists(paths.ClusterSpec))
	})

	t.Run("pre-boot spec sync succeeds without wg.utun", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		srcSpec := filepath.Join(t.TempDir(), "preboot-spec.json")
		writeTestSpecFile(t, srcSpec, spec)

		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultIfconfigBin {
					return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
				}
				if call.Name == DefaultPFctlBin && strings.Join(call.Args, " ") == "-si" {
					return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
				}
				return CmdResult{}, nil
			},
		}
		ctrl := NewController(paths, fr, nil)
		require.NoError(t, ctrl.SpecSync(context.Background(), srcSpec))
		assert.True(t, fileExists(paths.ClusterSpec))
	})

	t.Run("SpecSync error paths and default nil runner", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		defaultCtrl := NewController(paths, nil, nil)
		require.NotNil(t, defaultCtrl.Runner)
		require.Error(t, defaultCtrl.SpecSync(context.Background(), filepath.Join(t.TempDir(), "missing.json")))

		spec := testClusterSpec(t)
		srcSpec := filepath.Join(t.TempDir(), "err-spec.json")
		writeTestSpecFile(t, srcSpec, spec)

		// bridge100 inspect failure (non-ErrBridgeNotFound).
		ifconfigErr := &fakeRunner{
			handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
				return CmdResult{Stderr: []byte("permission denied")}, errors.New("exit 1")
			},
		}
		require.Error(t, NewController(paths, ifconfigErr, nil).SpecSync(context.Background(), srcSpec))

		// PF validation failure during SpecSync (must pass -o none).
		pfErr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultIfconfigBin {
					return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
				}
				if call.Name == DefaultPFctlBin && strings.Contains(strings.Join(call.Args, " "), "-nf") {
					return CmdResult{}, errors.New("pf syntax error")
				}
				if call.Name == DefaultPFctlBin && strings.Join(call.Args, " ") == "-si" {
					return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
				}
				return CmdResult{}, nil
			},
		}
		require.Error(t, NewController(paths, pfErr, nil).SpecSync(context.Background(), srcSpec))

		// Guest wg0 SSH sync failure when wg.utun is live.
		require.NoError(t, writeFileAtomic(paths.WGUtun, []byte("utun7\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644))
		sshErr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultIfconfigBin:
					return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
				case DefaultPFctlBin:
					if strings.Join(call.Args, " ") == "-si" {
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					}
					return CmdResult{}, nil
				case DefaultSSHBin:
					return CmdResult{}, errors.New("ssh unreachable")
				}
				return CmdResult{}, nil
			},
		}
		require.Error(t, NewController(paths, sshErr, nil).SpecSync(context.Background(), srcSpec))
	})
}

func TestControllerIngressOpenAndClose(t *testing.T) {
	t.Parallel()
	hostPriv := testWGKey(t, 1)
	hostPub := testWGKey(t, 2)
	guestPub := testWGKey(t, 3)

	t.Run("IngressOpen syncs enrolled peers with dump read-back, creates ingress.open, and reloads pf", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		// Omit HostWGPublicKey to also exercise wg pubkey derivation fallback!
		require.NoError(t, writeFileAtomic(paths.HostWGPrivateKey, []byte(hostPriv+"\n"), 0o600))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
		require.NoError(t, writeFileAtomic(paths.WGUtun, []byte("utun7\n"), 0o644))

		peerPub := spec.Network.Peers[0].PublicKey
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultSysctlBin:
					return CmdResult{Stdout: []byte("1\n")}, nil
				case DefaultIfconfigBin:
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultWGBin:
					return CmdResult{Stdout: []byte(hostPub + "\n")}, nil
				case DefaultSSHBin:
					assert.Contains(t, call.Stdin, peerPub+" 10.99.0.10/32")
					return CmdResult{Stdout: []byte(buildWGDump(guestPub,
						[2]string{hostPub, "10.99.0.254/32"},
						[2]string{peerPub, "10.99.0.10/32"},
					))}, nil
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					}
				}
				return CmdResult{}, nil
			},
		}

		ctrl := NewController(paths, fr, nil)
		require.NoError(t, ctrl.IngressOpen(context.Background()))
		assert.True(t, fileExists(paths.IngressOpen))
		anchorBytes, err := os.ReadFile(paths.PFAnchor)
		require.NoError(t, err)
		assert.Contains(t, string(anchorBytes), "rdr pass on en0")
	})

	t.Run("IngressOpen refuses when ip.forwarding is disabled or dump read-back mismatches", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))

		fwdOff := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultSysctlBin {
					return CmdResult{Stdout: []byte("0\n")}, nil
				}
				return CmdResult{}, nil
			},
		}
		err := NewController(paths, fwdOff, nil).IngressOpen(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "ip.forwarding")
		assert.False(t, fileExists(paths.IngressOpen))

		// Mismatched wg show wg0 dump (missing enrolled peer) must fail without creating ingress.open
		// and roll back both guest wg0 (.254-only) and closed host pf anchor.
		badDump := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultSysctlBin:
					return CmdResult{Stdout: []byte("1\n")}, nil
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
					return CmdResult{}, nil
				case DefaultSSHBin:
					return CmdResult{Stdout: []byte(buildWGDump(guestPub, [2]string{hostPub, "10.99.0.254/32"}))}, nil
				}
				return CmdResult{}, nil
			},
		}
		err = NewController(paths, badDump, nil).IngressOpen(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "missing expected peer")
		assert.False(t, fileExists(paths.IngressOpen))
		closedAnchor, readErr := os.ReadFile(paths.PFAnchor)
		require.NoError(t, readErr)
		assert.NotContains(t, string(closedAnchor), "rdr pass on en0")

		// Inactive bridge100/lease refused.
		noBridge := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				if call.Name == DefaultSysctlBin {
					return CmdResult{Stdout: []byte("1\n")}, nil
				}
				if call.Name == DefaultIfconfigBin {
					return CmdResult{Stderr: []byte("interface bridge100 does not exist")}, errors.New("exit 1")
				}
				return CmdResult{}, nil
			},
		}
		err = NewController(paths, noBridge, nil).IngressOpen(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "DHCP lease is not active")

		// PF reload failure rolls back ingress.open, restores closed pf anchor, AND prunes guest wg0 back to .254-only.
		peerPub := spec.Network.Peers[0].PublicKey
		var sshCalls []string
		var openValidateFailed bool
		pfFail := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultSysctlBin:
					return CmdResult{Stdout: []byte("1\n")}, nil
				case DefaultIfconfigBin:
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultSSHBin:
					sshCalls = append(sshCalls, call.Stdin)
					if len(sshCalls) == 1 {
						return CmdResult{Stdout: []byte(buildWGDump(guestPub,
							[2]string{hostPub, "10.99.0.254/32"},
							[2]string{peerPub, "10.99.0.10/32"},
						))}, nil
					}
					return CmdResult{Stdout: []byte(buildWGDump(guestPub, [2]string{hostPub, "10.99.0.254/32"}))}, nil
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					}
					if !openValidateFailed && strings.Contains(strings.Join(call.Args, " "), "-nf") {
						openValidateFailed = true
						return CmdResult{}, errors.New("pf validation failed")
					}
				}
				return CmdResult{}, nil
			},
		}
		err = NewController(paths, pfFail, nil).IngressOpen(context.Background())
		require.Error(t, err)
		assert.False(t, fileExists(paths.IngressOpen))
		require.Len(t, sshCalls, 2, "IngressOpen failure must roll back guest wg0 to .254-only")
		assert.Equal(t, hostPub+" 10.99.0.254/32\n", sshCalls[1])
		rolledBackAnchor, readErr := os.ReadFile(paths.PFAnchor)
		require.NoError(t, readErr)
		assert.NotContains(t, string(rolledBackAnchor), "rdr pass on en0", "IngressOpen rollback must restore closed on-disk pf anchor")

		// Missing or overly permissive (0644) persisted cluster-spec.json fails closed.
		emptyPaths := isolatedPaths(t)
		require.Error(t, NewController(emptyPaths, &fakeRunner{}, nil).IngressOpen(context.Background()))
		require.Error(t, NewController(emptyPaths, &fakeRunner{}, nil).IngressClose(context.Background()))
		require.Error(t, NewController(emptyPaths, &fakeRunner{}, nil).ForceCloseHostPF(context.Background()))

		badModePaths := isolatedPaths(t)
		specBytes, mErr := spec.MarshalCanonicalJSON()
		require.NoError(t, mErr)
		require.NoError(t, writeFileAtomic(badModePaths.ClusterSpec, specBytes, 0o644))
		require.Error(t, NewController(badModePaths, &fakeRunner{}, nil).IngressOpen(context.Background()))
		require.Error(t, NewController(badModePaths, &fakeRunner{}, nil).IngressClose(context.Background()))
		require.Error(t, NewController(badModePaths, &fakeRunner{}, nil).ForceCloseHostPF(context.Background()))
	})

	t.Run("IngressClose executes host-first closure before guest SSH and kills 4 tuples", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
		require.NoError(t, writeFileAtomic(paths.IngressOpen, []byte("open\n"), 0o600))

		var killedTuples [][]string
		var order []string
		var sshStdin string
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultSysctlBin:
					return CmdResult{Stdout: []byte("1\n")}, nil
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == ExternalInterface {
						return CmdResult{Stdout: []byte(sampleEn0Out)}, nil
					}
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultSSHBin:
					order = append(order, "ssh")
					assert.False(t, fileExists(paths.IngressOpen), "ingress.open must be removed before guest SSH runs")
					sshStdin = call.Stdin
					return CmdResult{Stdout: []byte(buildWGDump(guestPub, [2]string{hostPub, "10.99.0.254/32"}))}, nil
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-ss":
						return CmdResult{Stdout: []byte("bridge100 udp 192.0.2.10:51820 -> 192.168.64.5:51820 MULTIPLE:MULTIPLE\n")}, nil
					default:
						if len(call.Args) == 4 && call.Args[0] == "-k" {
							order = append(order, "pfctl-k")
							killedTuples = append(killedTuples, call.Args)
						}
					}
				}
				return CmdResult{}, nil
			},
		}

		ctrl := NewController(paths, fr, nil)
		require.NoError(t, ctrl.IngressClose(context.Background()))
		assert.Equal(t, hostPub+" 10.99.0.254/32\n", sshStdin)
		assert.False(t, fileExists(paths.IngressOpen))
		anchorBytes, err := os.ReadFile(paths.PFAnchor)
		require.NoError(t, err)
		assert.NotContains(t, string(anchorBytes), "rdr pass on en0")
		assert.Len(t, killedTuples, 4)
		assert.Equal(t, []string{"pfctl-k", "pfctl-k", "pfctl-k", "pfctl-k", "ssh"}, order)
	})

	t.Run("ForceCloseHostPF closes host pf and kills 4 tuples with zero guest SSH calls", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		paths.ExternalIface = "en1"
		spec := testClusterSpec(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
		require.NoError(t, writeFileAtomic(paths.IngressOpen, []byte("open\n"), 0o600))

		var sshCalled bool
		var killedTuples [][]string
		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == "en1" {
						return CmdResult{Stdout: []byte(sampleEn0Out)}, nil
					}
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultSSHBin:
					sshCalled = true
					return CmdResult{}, errors.New("ForceCloseHostPF must not invoke SSH")
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-ss":
						return CmdResult{Stdout: []byte("bridge100 udp 192.0.2.10:51820 -> 192.168.64.5:51820 MULTIPLE:MULTIPLE\n")}, nil
					default:
						if len(call.Args) == 4 && call.Args[0] == "-k" {
							killedTuples = append(killedTuples, call.Args)
						}
					}
				}
				return CmdResult{}, nil
			},
		}

		require.NoError(t, NewController(paths, fr, nil).ForceCloseHostPF(context.Background()))
		assert.False(t, sshCalled)
		assert.False(t, fileExists(paths.IngressOpen))
		assert.Len(t, killedTuples, 4)

		// Offline external interface (no IPv4) does NOT block ForceCloseHostPF and still kills VM-pair states.
		var offlineKills [][]string
		noIPv4 := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == "en1" {
						return CmdResult{Stdout: []byte("en1: flags=8863<UP>\n")}, nil
					}
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultPFctlBin:
					switch strings.Join(call.Args, " ") {
					case "-si":
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					case "-sr":
						return CmdResult{Stdout: []byte(sampleRootFilter)}, nil
					case "-sn":
						return CmdResult{Stdout: []byte(sampleRootNAT)}, nil
					case "-ss":
						return CmdResult{Stdout: []byte("bridge100 udp 192.0.2.10:51820 -> 192.168.64.5:51820 MULTIPLE:MULTIPLE\n")}, nil
					default:
						if len(call.Args) == 4 && call.Args[0] == "-k" {
							offlineKills = append(offlineKills, call.Args)
						}
					}
				}
				return CmdResult{}, nil
			},
		}
		require.NoError(t, NewController(paths, noIPv4, nil).ForceCloseHostPF(context.Background()))
		assert.Equal(t, [][]string{
			{"-k", "192.0.2.10", "-k", "192.168.64.5"},
			{"-k", "192.168.64.5", "-k", "192.0.2.10"},
		}, offlineKills)

		// Corrupt dhcpd_leases still falls back to writing & loading closed pre-lease anchor!
		corruptPaths := isolatedPaths(t)
		writeTestSpecFile(t, corruptPaths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(corruptPaths.DHCPDLeases, []byte("{\nunclosed\n"), 0o644))
		err := NewController(corruptPaths, noIPv4, nil).ForceCloseHostPF(context.Background())
		require.Error(t, err)
		fallbackAnchor, readErr := os.ReadFile(corruptPaths.PFAnchor)
		require.NoError(t, readErr)
		assert.Contains(t, string(fallbackAnchor), "pre-lease isolation ruleset")
		assert.NotContains(t, string(fallbackAnchor), "rdr pass")
	})

	t.Run("IngressClose reports guest wg0 read-back mismatch while still closing host pf fail-closed", func(t *testing.T) {
		t.Parallel()
		paths := isolatedPaths(t)
		spec := testClusterSpec(t)
		writeTestSpecFile(t, paths.ClusterSpec, spec)
		require.NoError(t, writeFileAtomic(paths.HostWGPublicKey, []byte(hostPub+"\n"), 0o644))
		require.NoError(t, writeFileAtomic(paths.DHCPDLeases, []byte(sampleDHCPDLeases), 0o644))
		require.NoError(t, writeFileAtomic(paths.IngressOpen, []byte("open\n"), 0o600))

		fr := &fakeRunner{
			handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
				switch call.Name {
				case DefaultIfconfigBin:
					if len(call.Args) == 1 && call.Args[0] == ExternalInterface {
						return CmdResult{Stdout: []byte(sampleEn0Out)}, nil
					}
					return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
				case DefaultSSHBin:
					// Rogue peer still present after prune!
					return CmdResult{Stdout: []byte(buildWGDump(guestPub,
						[2]string{hostPub, "10.99.0.254/32"},
						[2]string{spec.Network.Peers[0].PublicKey, "10.99.0.10/32"},
					))}, nil
				case DefaultPFctlBin:
					if strings.Join(call.Args, " ") == "-si" {
						return CmdResult{Stdout: []byte(samplePFEnabledOut)}, nil
					}
					return CmdResult{}, nil
				}
				return CmdResult{}, nil
			},
		}

		err := NewController(paths, fr, nil).IngressClose(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unexpected peer")
		// Host ingress.open marker is still removed fail-closed.
		assert.False(t, fileExists(paths.IngressOpen))
	})
}

func TestControllerMaintAndImageOps(t *testing.T) {
	t.Parallel()
	paths := isolatedPaths(t)
	spec := testClusterSpec(t)
	writeTestSpecFile(t, paths.ClusterSpec, spec)

	fr := &fakeRunner{}
	ctrl := NewController(paths, fr, nil)
	ctx := context.Background()

	t.Run("MaintOpen and MaintClose validation and SSH invocation", func(t *testing.T) {
		require.NoError(t, ctrl.MaintOpen(ctx, MaintModePull, 0))
		require.NoError(t, ctrl.MaintOpen(ctx, MaintModeApt, 600))
		require.NoError(t, ctrl.MaintClose(ctx))

		require.Error(t, ctrl.MaintOpen(ctx, "shell", 600))
		require.Error(t, ctrl.MaintOpen(ctx, MaintModePull, -1))
		require.Error(t, ctrl.MaintOpen(ctx, MaintModePull, 1801))

		calls := fr.recorded()
		require.Len(t, calls, 3)
		assert.Empty(t, calls[0].Stdin)
		assert.Equal(t, "600\n", calls[1].Stdin)
		assert.Contains(t, calls[2].Args, "close")
	})

	t.Run("ImageImport, ImagePrePull, ImageRetag, ImageReclaim", func(t *testing.T) {
		imgRunner := &fakeRunner{}
		imgCtrl := NewController(paths, imgRunner, nil)
		tarPath := filepath.Join(t.TempDir(), "img.tar")
		require.NoError(t, os.WriteFile(tarPath, []byte("oci-tar-bytes"), 0o600))
		symlinkPath := filepath.Join(t.TempDir(), "link.tar")
		require.NoError(t, os.Symlink(tarPath, symlinkPath))

		digest := "sha256:" + strings.Repeat("b", 64)

		require.NoError(t, imgCtrl.ImageImport(ctx, tarPath, "org/app:dev"))
		require.NoError(t, imgCtrl.ImagePrePull(ctx, "ghcr.io/org/app@"+digest))
		require.NoError(t, imgCtrl.ImageRetag(ctx, "org/app:dev", digest))
		require.NoError(t, imgCtrl.ImageReclaim(ctx))

		// Reject symlink tarball, empty path, and invalid/injected OCI refs.
		require.Error(t, imgCtrl.ImageImport(ctx, symlinkPath, "org/app:dev"))
		require.Error(t, imgCtrl.ImageImport(ctx, "", "org/app:dev"))
		require.Error(t, imgCtrl.ImageImport(ctx, tarPath, "org/app:dev;id"))
		require.Error(t, imgCtrl.ImagePrePull(ctx, "ghcr.io/org/app:latest"))
		require.Error(t, imgCtrl.ImageRetag(ctx, "org/app:dev", "sha256:bad"))

		calls := imgRunner.recorded()
		require.Len(t, calls, 4)
		assert.Equal(t, "oci-tar-bytes", calls[0].Stdin)
		assert.Contains(t, calls[0].Args, "docker.io/org/app:dev")
		assert.Contains(t, calls[1].Args, "ghcr.io/org/app@"+digest)
		assert.Contains(t, calls[2].Args, "@"+digest)
		assert.Contains(t, calls[3].Args, "reclaim")

		// Verify SSH execution failures propagate across MaintClose and Image* operations.
		failSSH := &fakeRunner{
			handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
				return CmdResult{}, errors.New("ssh down")
			},
		}
		failCtrl := NewController(paths, failSSH, nil)
		require.Error(t, failCtrl.MaintOpen(ctx, MaintModePull, 600))
		require.Error(t, failCtrl.MaintClose(ctx))
		require.Error(t, failCtrl.ImageImport(ctx, tarPath, "org/app:dev"))
		require.Error(t, failCtrl.ImagePrePull(ctx, "ghcr.io/org/app@"+digest))
		require.Error(t, failCtrl.ImageRetag(ctx, "bad-no-tag", digest))
		require.Error(t, failCtrl.ImageRetag(ctx, "org/app:dev", digest))
		require.Error(t, failCtrl.ImageReclaim(ctx))

		// Missing root spec fails cleanly on MaintClose and ImageReclaim.
		noSpecCtrl := NewController(isolatedPaths(t), &fakeRunner{}, nil)
		require.Error(t, noSpecCtrl.MaintClose(ctx))
		require.Error(t, noSpecCtrl.ImageReclaim(ctx))
	})
}
