package transport

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultPathsAndWithDefaults(t *testing.T) {
	t.Parallel()
	defaults := DefaultPaths()
	assert.Equal(t, "/var/db/berth/cluster-spec.json", defaults.ClusterSpec)
	assert.Equal(t, "/etc/pf.berth.conf", defaults.PFConf)
	assert.Equal(t, "/etc/pf.anchors/io.berth", defaults.PFAnchor)
	assert.Equal(t, "/var/run/berth-root/wg.utun", defaults.WGUtun)
	assert.Equal(t, DefaultSSHBin, defaults.SSHBin)

	custom := Paths{ClusterSpec: "/custom/spec.json"}.withDefaults()
	assert.Equal(t, "/custom/spec.json", custom.ClusterSpec)
	assert.Equal(t, defaults.IngressOpen, custom.IngressOpen)
	assert.Equal(t, defaults.PFctlBin, custom.PFctlBin)
}

func TestOSCmdRunnerRunAndStart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	runner := OSCmdRunner{}

	t.Run("run echo with env", func(t *testing.T) {
		t.Parallel()
		res, err := runner.Run(ctx, CmdSpec{
			Name: "/bin/echo",
			Args: []string{"hello-berth"},
			Env:  []string{"BERTH_TEST=1"},
		})
		require.NoError(t, err)
		assert.Equal(t, "hello-berth\n", string(res.Stdout))
	})

	t.Run("run cat with stdin", func(t *testing.T) {
		t.Parallel()
		res, err := runner.Run(ctx, CmdSpec{
			Name:  "/bin/cat",
			Stdin: strings.NewReader("stream-payload"),
		})
		require.NoError(t, err)
		assert.Equal(t, "stream-payload", string(res.Stdout))
	})

	t.Run("run rejects empty name", func(t *testing.T) {
		t.Parallel()
		_, err := runner.Run(ctx, CmdSpec{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "must not be empty")
	})

	t.Run("run reports failing exit code", func(t *testing.T) {
		t.Parallel()
		_, err := runner.Run(ctx, CmdSpec{Name: "/usr/bin/false"})
		require.Error(t, err)
	})

	t.Run("start and terminate process", func(t *testing.T) {
		t.Parallel()
		proc, err := runner.Start(ctx, CmdSpec{
			Name:  "/bin/cat",
			Env:   []string{"BERTH_PROC=1"},
			Stdin: strings.NewReader("hi"),
		})
		require.NoError(t, err)
		require.NoError(t, proc.Wait())

		longProc, err := runner.Start(ctx, CmdSpec{Name: "/bin/sleep", Args: []string{"30"}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = longProc.Kill() })
		require.NoError(t, longProc.Signal(syscall.SIGTERM))
		require.Error(t, longProc.Wait())

		// Start must not SIGKILL child immediately on ctx cancel; stopProcess sends SIGTERM.
		cCtx, cCancel := context.WithCancel(context.Background())
		surviveProc, err := runner.Start(cCtx, CmdSpec{Name: "/bin/sleep", Args: []string{"30"}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = surviveProc.Kill() })
		cCancel()
		require.NoError(t, surviveProc.Signal(syscall.SIGTERM))
		require.Error(t, surviveProc.Wait())
	})

	t.Run("run enforces MaxOutputBytes on stdout and stderr", func(t *testing.T) {
		t.Parallel()
		_, err := runner.Run(ctx, CmdSpec{
			Name:           "/bin/echo",
			Args:           []string{strings.Repeat("x", 128)},
			MaxOutputBytes: 32,
		})
		require.ErrorIs(t, err, errOutputLimitExceeded)

		_, err = runner.Run(ctx, CmdSpec{
			Name:           "/bin/sh",
			Args:           []string{"-c", "printf '%s' " + strings.Repeat("e", 128) + " >&2"},
			MaxOutputBytes: 32,
		})
		require.ErrorIs(t, err, errOutputLimitExceeded)
	})

	t.Run("start rejects empty name, canceled ctx, and missing binary", func(t *testing.T) {
		t.Parallel()
		_, err := runner.Start(ctx, CmdSpec{})
		require.Error(t, err)
		canceledCtx, cancel := context.WithCancel(ctx)
		cancel()
		_, err = runner.Start(canceledCtx, CmdSpec{Name: "/bin/echo"})
		require.Error(t, err)
		_, err = runner.Start(ctx, CmdSpec{Name: "/nonexistent/berth-bin"})
		require.Error(t, err)
	})
}

func TestSSHClient(t *testing.T) {
	t.Parallel()
	paths := isolatedPaths(t)

	t.Run("rejects invalid host and relative paths", func(t *testing.T) {
		t.Parallel()
		_, err := NewSSHClient(paths, netip.MustParseAddr("::1"), nil)
		require.Error(t, err)

		badKey := paths
		badKey.HostSSHKey = "relative/key"
		_, err = NewSSHClient(badKey, netip.MustParseAddr("10.99.0.1"), nil)
		require.Error(t, err)

		badKH := paths
		badKH.GuestKnownHosts = "relative/known_hosts"
		_, err = NewSSHClient(badKH, netip.MustParseAddr("10.99.0.1"), nil)
		require.Error(t, err)
	})

	t.Run("pins hardened flags and passes stdin", func(t *testing.T) {
		t.Parallel()
		fr := &fakeRunner{}
		client, err := NewSSHClient(paths, netip.MustParseAddr("10.99.0.1"), fr)
		require.NoError(t, err)

		_, err = client.Run(context.Background(), strings.NewReader("peer-data\n"), "sudo", "-n", "/usr/local/libexec/berth-maint", "close")
		require.NoError(t, err)

		calls := fr.recorded()
		require.Len(t, calls, 1)
		assert.Equal(t, DefaultSSHBin, calls[0].Name)
		assert.Equal(t, "peer-data\n", calls[0].Stdin)
		assert.Contains(t, calls[0].Args, "BatchMode=yes")
		assert.Contains(t, calls[0].Args, "ClearAllForwardings=yes")
		assert.Contains(t, calls[0].Args, "ProxyCommand=none")
		assert.Contains(t, calls[0].Args, "StrictHostKeyChecking=yes")
		assert.Contains(t, calls[0].Args, "GlobalKnownHostsFile=/dev/null")
		assert.Contains(t, calls[0].Args, "IdentitiesOnly=yes")
		assert.Contains(t, calls[0].Args, "ControlPath=none")
		assert.Contains(t, calls[0].Args, "UpdateHostKeys=no")
		assert.Contains(t, calls[0].Args, "HostKeyAlgorithms=ssh-ed25519")
		assert.Contains(t, calls[0].Args, "ServerAliveInterval=5")
		assert.Contains(t, calls[0].Args, "ServerAliveCountMax=3")
		assert.Contains(t, calls[0].Args, "UserKnownHostsFile="+paths.GuestKnownHosts)
		assert.Contains(t, calls[0].Args, "berth-op@10.99.0.1")

		// Bounded SSH output cap rejects oversized guest stdout/stderr.
		oversized := &fakeRunner{
			handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
				return CmdResult{Stdout: make([]byte, DefaultMaxSSHOutputBytes+1)}, nil
			},
		}
		capClient, err := NewSSHClient(paths, netip.MustParseAddr("10.99.0.1"), oversized)
		require.NoError(t, err)
		_, err = capClient.Run(context.Background(), nil, "sudo", "-n", "/usr/local/libexec/berth-maint", "diag")
		require.ErrorIs(t, err, errOutputLimitExceeded)
	})

	t.Run("rejects empty and shell-metacharacter remote args", func(t *testing.T) {
		t.Parallel()
		fr := &fakeRunner{}
		client, err := NewSSHClient(paths, netip.MustParseAddr("10.99.0.1"), fr)
		require.NoError(t, err)

		cases := []struct {
			name string
			args []string
		}{
			{name: "empty args", args: nil},
			{name: "semicolon injection", args: []string{"sudo", "id;rm"}},
			{name: "command substitution", args: []string{"$(whoami)"}},
			{name: "whitespace in arg", args: []string{"arg with space"}},
			{name: "pipe injection", args: []string{"cmd|cat"}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := client.Run(context.Background(), nil, tc.args...)
				require.Error(t, err)
			})
		}
		assert.Empty(t, fr.recorded())
	})
}

func TestReadRegularFileAndWriteAtomic(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	dst := filepath.Join(dir, "sub", "data.txt")
	require.NoError(t, writeFileAtomic(dst, []byte("hello"), 0o600))

	got, err := readRegularFile(dst, 1024)
	require.NoError(t, err)
	assert.Equal(t, "hello", string(got))

	// Exceeding maxBytes must fail.
	_, err = readRegularFile(dst, 3)
	require.Error(t, err)

	// Symlinks must be refused via O_NOFOLLOW.
	link := filepath.Join(dir, "link.txt")
	require.NoError(t, os.Symlink(dst, link))
	_, err = readRegularFile(link, 1024)
	require.Error(t, err)

	// Directories must be refused.
	_, err = readRegularFile(dir, 1024)
	require.Error(t, err)

	// Custody checks enforce permissions: privateOnly rejects 0644; group/world-writable always rejected.
	pubFile := filepath.Join(dir, "pub.txt")
	require.NoError(t, writeFileAtomic(pubFile, []byte("pub"), 0o644))
	gotPub, err := readCustodyFile(pubFile, 1024, false)
	require.NoError(t, err)
	assert.Equal(t, "pub", string(gotPub))
	_, err = readCustodyFile(pubFile, 1024, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "group/other access")

	worldWrite := filepath.Join(dir, "world.txt")
	require.NoError(t, writeFileAtomic(worldWrite, []byte("bad"), 0o666))
	_, err = readCustodyFile(worldWrite, 1024, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "group/world writable")
}
