package vm

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func assertWellFormedXML(t *testing.T, data []byte) {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		_, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return
		}
		require.NoError(t, err, "plist must be well-formed XML")
	}
}

func TestRenderPlists(t *testing.T) {
	paths := DefaultHostPaths()

	t.Run("RenderVMPlist matches io.berth.vm contract", func(t *testing.T) {
		data, err := RenderVMPlist(paths)
		require.NoError(t, err)
		assertWellFormedXML(t, data)

		text := string(data)
		assert.Contains(t, text, "<key>Label</key>\n  <string>io.berth.vm</string>")
		assert.Contains(t, text, "<string>/usr/local/bin/berth</string>")
		assert.Contains(t, text, "<string>vm-exec</string>")
		assert.Contains(t, text, "<key>RunAtLoad</key>\n  <true/>")
		assert.Contains(t, text, "<key>KeepAlive</key>\n  <dict>\n    <key>SuccessfulExit</key>\n    <false/>\n  </dict>")
		assert.Contains(t, text, "<key>ExitTimeOut</key>\n  <integer>90</integer>")
		assert.Contains(t, text, "<key>ThrottleInterval</key>\n  <integer>10</integer>")
	})

	t.Run("RenderPFPlist matches io.berth.pf contract", func(t *testing.T) {
		data, err := RenderPFPlist(paths)
		require.NoError(t, err)
		assertWellFormedXML(t, data)

		text := string(data)
		assert.Contains(t, text, "<key>Label</key>\n  <string>io.berth.pf</string>")
		assert.Contains(t, text, "<string>pf-exec</string>")
		assert.Contains(t, text, "<key>KeepAlive</key>\n  <true/>")
		assert.NotContains(t, text, "ExitTimeOut")
	})

	t.Run("RenderWGPlist matches io.berth.wg contract", func(t *testing.T) {
		data, err := RenderWGPlist(paths)
		require.NoError(t, err)
		assertWellFormedXML(t, data)

		text := string(data)
		assert.Contains(t, text, "<key>Label</key>\n  <string>io.berth.wg</string>")
		assert.Contains(t, text, "<string>wg-exec</string>")
		assert.Contains(t, text, "<key>KeepAlive</key>\n  <true/>")
	})

	t.Run("rejects invalid HostPaths across all renderers", func(t *testing.T) {
		badXML := paths
		badXML.BerthBinary = "/usr/local/bin/berth<inject>"
		_, err := RenderVMPlist(badXML)
		require.Error(t, err)
		_, err = RenderPFPlist(badXML)
		require.Error(t, err)
		_, err = RenderWGPlist(badXML)
		require.Error(t, err)

		badPath := paths
		badPath.StateDir = "relative/state"
		_, err = RenderVMPlist(badPath)
		require.Error(t, err)
		_, err = RenderPFPlist(badPath)
		require.Error(t, err)
		_, err = RenderWGPlist(badPath)
		require.Error(t, err)
	})
}

func TestRenderLaunchDaemonPlistValidation(t *testing.T) {
	validBase := func() LaunchDaemonConfig {
		return LaunchDaemonConfig{
			Label:            ServiceLabelVM,
			ProgramArguments: []string{"/usr/local/bin/berth", "vm-exec"},
			RunAtLoad:        true,
			KeepAliveOnCrash: true,
			ThrottleInterval: 10,
			ExitTimeOut:      90,
		}
	}

	cases := []struct {
		name   string
		mutate func(*LaunchDaemonConfig)
	}{
		{name: "empty label", mutate: func(c *LaunchDaemonConfig) { c.Label = "" }},
		{name: "label with slash traversal", mutate: func(c *LaunchDaemonConfig) { c.Label = "io.berth/vm" }},
		{name: "label with dotdot traversal", mutate: func(c *LaunchDaemonConfig) { c.Label = "io..berth.vm" }},
		{name: "label with leading dot", mutate: func(c *LaunchDaemonConfig) { c.Label = ".io.berth.vm" }},
		{name: "label with space", mutate: func(c *LaunchDaemonConfig) { c.Label = "io.berth vm" }},
		{name: "xml tag injection in label", mutate: func(c *LaunchDaemonConfig) { c.Label = "io.berth</string><key>Evil</key>" }},
		{name: "ampersand in binary path", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments[0] = "/usr/local/bin/a&b" }},
		{name: "single quote in arg", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments[1] = "vm'exec" }},
		{name: "double quote in arg", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments[1] = `vm"exec` }},
		{name: "newline control char in arg", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments[1] = "vm\nexec" }},
		{name: "NUL control char in label", mutate: func(c *LaunchDaemonConfig) { c.Label = "io.berth\x00vm" }},
		{name: "empty program args", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments = nil }},
		{name: "relative binary path", mutate: func(c *LaunchDaemonConfig) { c.ProgramArguments[0] = "berth" }},
		{name: "both KeepAlive modes set", mutate: func(c *LaunchDaemonConfig) { c.KeepAliveAlways = true; c.KeepAliveOnCrash = true }},
		{name: "negative ThrottleInterval", mutate: func(c *LaunchDaemonConfig) { c.ThrottleInterval = -1 }},
		{name: "negative ExitTimeOut", mutate: func(c *LaunchDaemonConfig) { c.ExitTimeOut = -5 }},
		{name: "relative stdout path", mutate: func(c *LaunchDaemonConfig) { c.StandardOutPath = "out.log" }},
		{name: "xml-unsafe stderr path", mutate: func(c *LaunchDaemonConfig) { c.StandardErrorPath = "/var/log/a>b.log" }},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := validBase()
			tc.mutate(&cfg)
			_, err := RenderLaunchDaemonPlist(cfg)
			require.Error(t, err)
		})
	}
}

func TestInstallLaunchDaemons(t *testing.T) {
	paths := testHostPaths(t)
	require.NoError(t, os.MkdirAll(paths.LaunchDaemonsDir, 0o750))
	rec := &chownRecorder{}

	require.NoError(t, InstallLaunchDaemons(paths, testIdentity(), rec.fn()))

	root, err := os.OpenRoot(paths.LaunchDaemonsDir)
	require.NoError(t, err)
	t.Cleanup(func() { _ = root.Close() })

	for _, label := range []string{ServiceLabelVM, ServiceLabelPF, ServiceLabelWG} {
		p := paths.PlistPath(label)
		info, err := os.Lstat(p)
		require.NoError(t, err)
		assert.Equal(t, os.FileMode(0o644), info.Mode().Perm())
		data, err := root.ReadFile(label + ".plist")
		require.NoError(t, err)
		assertWellFormedXML(t, data)
		assert.Contains(t, string(data), "<string>"+label+"</string>")
	}

	bad := paths
	bad.StateDir = "relative"
	require.Error(t, InstallLaunchDaemons(bad, testIdentity(), nil))

	t.Run("verifyBerthBinary enforces root ownership and non-writable permissions", func(t *testing.T) {
		origEUID := getEUIDFunc
		origLstat := lstatPathFunc
		t.Cleanup(func() {
			getEUIDFunc = origEUID
			lstatPathFunc = origLstat
		})

		// Non-root rejects symlink and group-writable binary when present.
		getEUIDFunc = func() int { return 501 }
		binDir := shortTempDir(t)
		realBin := filepath.Join(binDir, "berth")
		require.NoError(t, os.WriteFile(realBin, []byte("bin"), 0o600))
		require.NoError(t, verifyBerthBinary(realBin))

		linkBin := filepath.Join(binDir, "berth-link")
		require.NoError(t, os.Symlink(realBin, linkBin))
		require.Error(t, verifyBerthBinary(linkBin))

		badBinPaths := paths
		badBinPaths.BerthBinary = linkBin
		require.Error(t, InstallLaunchDaemons(badBinPaths, testIdentity(), nil))

		lstatPathFunc = func(string) (os.FileInfo, error) {
			return fakeFileInfo{mode: 0o775, uid: 501}, nil
		}
		require.Error(t, verifyBerthBinary(realBin))

		// Root (euid == 0) enforces existence, uid == 0, regular file, and mode&0o022 == 0.
		getEUIDFunc = func() int { return 0 }
		lstatPathFunc = func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }
		require.Error(t, verifyBerthBinary("/usr/local/bin/berth"))

		lstatPathFunc = func(string) (os.FileInfo, error) {
			return fakeFileInfo{mode: 0o755, uid: 501}, nil
		}
		require.Error(t, verifyBerthBinary("/usr/local/bin/berth"))

		lstatPathFunc = func(string) (os.FileInfo, error) {
			return fakeFileInfo{mode: 0o775, uid: 0}, nil
		}
		require.Error(t, verifyBerthBinary("/usr/local/bin/berth"))

		lstatPathFunc = func(p string) (os.FileInfo, error) {
			if p == "/usr/local/bin" {
				return fakeFileInfo{mode: fs.ModeDir | 0o775, uid: 0}, nil
			}
			return fakeFileInfo{mode: 0o755, uid: 0}, nil
		}
		require.Error(t, verifyBerthBinary("/usr/local/bin/berth"))

		lstatPathFunc = func(p string) (os.FileInfo, error) {
			if p == "/usr/local/bin" {
				return fakeFileInfo{mode: fs.ModeDir | 0o755, uid: 0}, nil
			}
			return fakeFileInfo{mode: 0o755, uid: 0}, nil
		}
		require.NoError(t, verifyBerthBinary("/usr/local/bin/berth"))
	})
}

type fakeFileInfo struct {
	mode fs.FileMode
	uid  uint32
}

func (f fakeFileInfo) Name() string       { return "berth" }
func (f fakeFileInfo) Size() int64        { return 1024 }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

func TestUnloadLaunchDaemons(t *testing.T) {
	t.Run("boots out and disables active services", func(t *testing.T) {
		runner := &fakeCmdRunner{}
		require.NoError(t, UnloadLaunchDaemons(context.Background(), runner, []string{ServiceLabelVM, ServiceLabelWG}, true, discardLogger()))

		calls := runner.recorded()
		require.Len(t, calls, 4)
		assert.Equal(t, []string{"bootout", "system/io.berth.vm"}, calls[0].args)
		assert.Equal(t, []string{"disable", "system/io.berth.vm"}, calls[1].args)
		assert.Equal(t, []string{"bootout", "system/io.berth.wg"}, calls[2].args)
		assert.Equal(t, []string{"disable", "system/io.berth.wg"}, calls[3].args)
	})

	t.Run("tolerates already-unloaded service when print confirms absence", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "bootout" || args[0] == "print" {
					return []byte("Could not find service"), errors.New("exit 113")
				}
				return nil, nil
			},
		}
		require.NoError(t, UnloadLaunchDaemons(context.Background(), runner, []string{ServiceLabelVM}, true, discardLogger()))
	})

	t.Run("fails if bootout errors while service remains loaded", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "bootout" {
					return []byte("busy"), errors.New("exit 1")
				}
				return []byte("state = running\n"), nil
			},
		}
		err := UnloadLaunchDaemons(context.Background(), runner, []string{ServiceLabelVM}, false, discardLogger())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "remains loaded")
	})

	t.Run("negative errors", func(t *testing.T) {
		require.Error(t, UnloadLaunchDaemons(context.Background(), nil, []string{ServiceLabelVM}, false, discardLogger()))
		require.Error(t, UnloadLaunchDaemons(context.Background(), &fakeCmdRunner{}, []string{"bad<label>"}, false, discardLogger()))

		failDisable := &fakeCmdRunner{handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "disable" {
				return []byte("denied"), errors.New("exit 1")
			}
			return nil, nil
		}}
		require.Error(t, UnloadLaunchDaemons(context.Background(), failDisable, []string{ServiceLabelVM}, true, discardLogger()))
	})
}

func TestBootstrapLaunchDaemon(t *testing.T) {
	paths := testHostPaths(t)

	t.Run("unloaded service runs enable -> print -> bootstrap", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "print" {
					return nil, errors.New("not loaded")
				}
				return nil, nil
			},
		}
		require.NoError(t, BootstrapLaunchDaemon(context.Background(), runner, paths, ServiceLabelVM, discardLogger()))
		calls := runner.recorded()
		require.Len(t, calls, 3)
		assert.Equal(t, []string{"enable", "system/io.berth.vm"}, calls[0].args)
		assert.Equal(t, []string{"print", "system/io.berth.vm"}, calls[1].args)
		assert.Equal(t, []string{"bootstrap", "system", paths.PlistPath(ServiceLabelVM)}, calls[2].args)
	})

	t.Run("loaded and running service does not kill or kickstart", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "print" {
					return []byte("system/io.berth.vm = {\n\tstate = running\n\tpid = 1234\n}\n"), nil
				}
				return nil, nil
			},
		}
		require.NoError(t, BootstrapLaunchDaemon(context.Background(), runner, paths, ServiceLabelVM, discardLogger()))
		calls := runner.recorded()
		require.Len(t, calls, 2)
		assert.Equal(t, "enable", calls[0].args[0])
		assert.Equal(t, "print", calls[1].args[0])
	})

	t.Run("loaded but not running service kickstarts WITHOUT -k", func(t *testing.T) {
		runner := &fakeCmdRunner{
			handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
				if args[0] == "print" {
					return []byte("system/io.berth.vm = {\n\tstate = not running\n}\n"), nil
				}
				return nil, nil
			},
		}
		require.NoError(t, BootstrapLaunchDaemon(context.Background(), runner, paths, ServiceLabelVM, discardLogger()))
		calls := runner.recorded()
		require.Len(t, calls, 3)
		assert.Equal(t, []string{"kickstart", "system/io.berth.vm"}, calls[2].args)
		assert.NotContains(t, strings.Join(calls[2].args, " "), "-k")
	})

	t.Run("negative error cases", func(t *testing.T) {
		require.Error(t, BootstrapLaunchDaemon(context.Background(), nil, paths, ServiceLabelVM, discardLogger()))
		require.Error(t, BootstrapLaunchDaemon(context.Background(), &fakeCmdRunner{}, HostPaths{}, ServiceLabelVM, discardLogger()))
		require.Error(t, BootstrapLaunchDaemon(context.Background(), &fakeCmdRunner{}, paths, "bad&label", discardLogger()))

		failEnable := &fakeCmdRunner{handler: func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("err"), errors.New("exit 1")
		}}
		require.Error(t, BootstrapLaunchDaemon(context.Background(), failEnable, paths, ServiceLabelVM, discardLogger()))

		failBootstrap := &fakeCmdRunner{handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "print" || args[0] == "bootstrap" {
				return []byte("err"), errors.New("exit 1")
			}
			return nil, nil
		}}
		require.Error(t, BootstrapLaunchDaemon(context.Background(), failBootstrap, paths, ServiceLabelVM, discardLogger()))

		failKickstart := &fakeCmdRunner{handler: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if args[0] == "print" {
				return []byte("state = not running\n"), nil
			}
			if args[0] == "kickstart" {
				return []byte("err"), errors.New("exit 1")
			}
			return nil, nil
		}}
		require.Error(t, BootstrapLaunchDaemon(context.Background(), failKickstart, paths, ServiceLabelVM, discardLogger()))
	})
}
