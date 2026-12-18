package vm

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

var (
	launchdLabelPattern = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	getEUIDFunc         = os.Geteuid
	lstatPathFunc       = os.Lstat
)

const (
	launchctlPath         = "/bin/launchctl"
	vmExitTimeoutSeconds  = 90
	defaultThrottleSecond = 10
	plistFileMode         = 0o644
)

// LaunchDaemonConfig defines the declarative fields rendered into a macOS LaunchDaemon plist.
type LaunchDaemonConfig struct {
	Label             string
	ProgramArguments  []string
	RunAtLoad         bool
	KeepAliveAlways   bool
	KeepAliveOnCrash  bool
	ThrottleInterval  int
	ExitTimeOut       int
	StandardOutPath   string
	StandardErrorPath string
}

// RenderLaunchDaemonPlist validates all fields against control and XML-unsafe characters
// and renders a well-formed Apple property list XML document.
func RenderLaunchDaemonPlist(cfg LaunchDaemonConfig) ([]byte, error) {
	if err := validateLaunchDaemonConfig(cfg); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	buf.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	buf.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	buf.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	writePlistKeyString(&buf, "Label", cfg.Label)
	buf.WriteString("  <key>ProgramArguments</key>\n  <array>\n")
	for _, arg := range cfg.ProgramArguments {
		buf.WriteString("    <string>")
		writeEscapedXML(&buf, arg)
		buf.WriteString("</string>\n")
	}
	buf.WriteString("  </array>\n")
	writePlistKeyBool(&buf, "RunAtLoad", cfg.RunAtLoad)
	switch {
	case cfg.KeepAliveAlways:
		writePlistKeyBool(&buf, "KeepAlive", true)
	case cfg.KeepAliveOnCrash:
		buf.WriteString("  <key>KeepAlive</key>\n  <dict>\n")
		buf.WriteString("    <key>SuccessfulExit</key>\n    <false/>\n")
		buf.WriteString("  </dict>\n")
	}
	if cfg.ThrottleInterval > 0 {
		writePlistKeyInt(&buf, "ThrottleInterval", cfg.ThrottleInterval)
	}
	if cfg.ExitTimeOut > 0 {
		writePlistKeyInt(&buf, "ExitTimeOut", cfg.ExitTimeOut)
	}
	if cfg.StandardOutPath != "" {
		writePlistKeyString(&buf, "StandardOutPath", cfg.StandardOutPath)
	}
	if cfg.StandardErrorPath != "" {
		writePlistKeyString(&buf, "StandardErrorPath", cfg.StandardErrorPath)
	}
	buf.WriteString("</dict>\n</plist>\n")
	return buf.Bytes(), nil
}

func validateLaunchDaemonConfig(cfg LaunchDaemonConfig) error {
	if err := validateLaunchdLabel(cfg.Label); err != nil {
		return err
	}
	if len(cfg.ProgramArguments) == 0 {
		return errors.New("LaunchDaemon ProgramArguments must not be empty")
	}
	if !isCleanAbsPath(cfg.ProgramArguments[0]) {
		return fmt.Errorf("LaunchDaemon binary %q must be a clean absolute path", cfg.ProgramArguments[0])
	}
	for i, arg := range cfg.ProgramArguments {
		if err := validatePlistToken(fmt.Sprintf("ProgramArguments[%d]", i), arg); err != nil {
			return err
		}
	}
	if cfg.KeepAliveAlways && cfg.KeepAliveOnCrash {
		return errors.New("KeepAliveAlways and KeepAliveOnCrash are mutually exclusive")
	}
	if cfg.ThrottleInterval < 0 {
		return fmt.Errorf("ThrottleInterval %d must be non-negative", cfg.ThrottleInterval)
	}
	if cfg.ExitTimeOut < 0 {
		return fmt.Errorf("ExitTimeOut %d must be non-negative", cfg.ExitTimeOut)
	}
	if cfg.StandardOutPath != "" {
		if err := validatePlistAbsPath("StandardOutPath", cfg.StandardOutPath); err != nil {
			return err
		}
	}
	if cfg.StandardErrorPath != "" {
		if err := validatePlistAbsPath("StandardErrorPath", cfg.StandardErrorPath); err != nil {
			return err
		}
	}
	return nil
}

func validateLaunchdLabel(label string) error {
	if err := validatePlistToken("Label", label); err != nil {
		return err
	}
	if !launchdLabelPattern.MatchString(label) || strings.Contains(label, "..") || strings.HasPrefix(label, ".") || strings.HasSuffix(label, ".") {
		return fmt.Errorf("launchd label %q must match ^[A-Za-z0-9._-]+$ without path traversal", label)
	}
	return nil
}

func verifyBerthBinary(path string) error {
	return verifyHostBinary("berth binary", path)
}

func verifyHostBinary(label, path string) error {
	info, err := lstatPathFunc(path)
	euid := getEUIDFunc()
	if err != nil {
		if euid != 0 && errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("lstat %s %q: %w", label, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("%s %q must be a regular non-symlink file", label, path)
	}
	if info.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s %q must not be group or world writable (mode %04o)", label, path, info.Mode().Perm())
	}
	if euid == 0 {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return fmt.Errorf("%s %q must be owned by root (uid 0)", label, path)
		}
		if err := verifyHostBinaryParentDir(label, filepath.Dir(path)); err != nil {
			return err
		}
	}
	return nil
}

func verifyHostBinaryParentDir(label, dir string) error {
	dirInfo, err := lstatPathFunc(dir)
	if err != nil {
		return fmt.Errorf("lstat %s parent dir %q: %w", label, dir, err)
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		return fmt.Errorf("%s parent dir %q must be a real directory", label, dir)
	}
	if dirInfo.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s parent dir %q must not be group or world writable (mode %04o)", label, dir, dirInfo.Mode().Perm())
	}
	return nil
}

func validatePlistToken(field, val string) error {
	if strings.TrimSpace(val) == "" {
		return fmt.Errorf("%s must not be empty", field)
	}
	if hasControlChars(val) || strings.ContainsAny(val, "&<>'\"") {
		return fmt.Errorf("%s %q contains control or XML-unsafe characters", field, val)
	}
	return nil
}

func validatePlistAbsPath(field, p string) error {
	if !isCleanAbsPath(p) {
		return fmt.Errorf("%s %q must be a clean absolute path", field, p)
	}
	return validatePlistToken(field, p)
}

func writePlistKeyString(buf *bytes.Buffer, key, val string) {
	buf.WriteString("  <key>")
	writeEscapedXML(buf, key)
	buf.WriteString("</key>\n  <string>")
	writeEscapedXML(buf, val)
	buf.WriteString("</string>\n")
}

func writePlistKeyBool(buf *bytes.Buffer, key string, val bool) {
	buf.WriteString("  <key>")
	writeEscapedXML(buf, key)
	if val {
		buf.WriteString("</key>\n  <true/>\n")
		return
	}
	buf.WriteString("</key>\n  <false/>\n")
}

func writePlistKeyInt(buf *bytes.Buffer, key string, val int) {
	buf.WriteString("  <key>")
	writeEscapedXML(buf, key)
	buf.WriteString("</key>\n  <integer>")
	buf.WriteString(strconv.Itoa(val))
	buf.WriteString("</integer>\n")
}

func writeEscapedXML(buf *bytes.Buffer, s string) {
	_ = xml.EscapeText(buf, []byte(s))
}

// RenderVMPlist renders the io.berth.vm LaunchDaemon plist running berth vm-exec
// with RunAtLoad=true, KeepAlive={SuccessfulExit: false}, and ExitTimeOut=90.
func RenderVMPlist(paths HostPaths) ([]byte, error) {
	if err := paths.Validate(); err != nil {
		return nil, err
	}
	return RenderLaunchDaemonPlist(LaunchDaemonConfig{
		Label:             ServiceLabelVM,
		ProgramArguments:  []string{paths.BerthBinary, "vm-exec"},
		RunAtLoad:         true,
		KeepAliveOnCrash:  true,
		ThrottleInterval:  defaultThrottleSecond,
		ExitTimeOut:       vmExitTimeoutSeconds,
		StandardOutPath:   filepath.Join(paths.VMDir(), "vm-exec.out.log"),
		StandardErrorPath: filepath.Join(paths.VMDir(), "vm-exec.err.log"),
	})
}

// RenderPFPlist renders the io.berth.pf LaunchDaemon plist running berth pf-exec.
func RenderPFPlist(paths HostPaths) ([]byte, error) {
	if err := paths.Validate(); err != nil {
		return nil, err
	}
	return RenderLaunchDaemonPlist(LaunchDaemonConfig{
		Label:             ServiceLabelPF,
		ProgramArguments:  []string{paths.BerthBinary, "pf-exec"},
		RunAtLoad:         true,
		KeepAliveAlways:   true,
		ThrottleInterval:  defaultThrottleSecond,
		StandardOutPath:   filepath.Join(paths.StateDir, "pf-exec.out.log"),
		StandardErrorPath: filepath.Join(paths.StateDir, "pf-exec.err.log"),
	})
}

// RenderWGPlist renders the io.berth.wg LaunchDaemon plist running berth wg-exec.
func RenderWGPlist(paths HostPaths) ([]byte, error) {
	if err := paths.Validate(); err != nil {
		return nil, err
	}
	return RenderLaunchDaemonPlist(LaunchDaemonConfig{
		Label:             ServiceLabelWG,
		ProgramArguments:  []string{paths.BerthBinary, "wg-exec"},
		RunAtLoad:         true,
		KeepAliveAlways:   true,
		ThrottleInterval:  defaultThrottleSecond,
		StandardOutPath:   filepath.Join(paths.StateDir, "wg-exec.out.log"),
		StandardErrorPath: filepath.Join(paths.StateDir, "wg-exec.err.log"),
	})
}

// InstallLaunchDaemons validates BerthBinary custody and atomically installs
// io.berth.{vm,pf,wg} plists with 0644 root:wheel custody.
func InstallLaunchDaemons(paths HostPaths, ids HostIdentity, chown ChownFunc) error {
	if err := paths.Validate(); err != nil {
		return err
	}
	if err := verifyBerthBinary(paths.BerthBinary); err != nil {
		return err
	}
	entries := []struct {
		label  string
		render func(HostPaths) ([]byte, error)
	}{
		{label: ServiceLabelVM, render: RenderVMPlist},
		{label: ServiceLabelPF, render: RenderPFPlist},
		{label: ServiceLabelWG, render: RenderWGPlist},
	}
	for _, entry := range entries {
		data, err := entry.render(paths)
		if err != nil {
			return fmt.Errorf("render %s plist: %w", entry.label, err)
		}
		// macOS launchd requires 0644 root:wheel ownership on /Library/LaunchDaemons/*.plist.
		if err := WriteFileAtomicOwned(paths.PlistPath(entry.label), data, plistFileMode, ids.RootUID, ids.WheelGID, chown); err != nil {
			return fmt.Errorf("install %s plist: %w", entry.label, err)
		}
	}
	return nil
}

// UnloadLaunchDaemons boots out and optionally disables each named launchd service.
func UnloadLaunchDaemons(
	ctx context.Context,
	runner CmdRunner,
	labels []string,
	disable bool,
	logger *slog.Logger,
) error {
	log := defaultLogger(logger).With("func", "UnloadLaunchDaemons")
	if runner == nil {
		return errors.New("command runner is required to unload launch daemons")
	}
	for _, label := range labels {
		if err := validateLaunchdLabel(label); err != nil {
			return err
		}
		target := "system/" + label
		if out, err := runner.Run(ctx, launchctlPath, "bootout", target); err != nil {
			if _, printErr := runner.Run(ctx, launchctlPath, "print", target); printErr == nil {
				return fmt.Errorf("launchctl bootout %s failed while service remains loaded: %w: %s",
					target, err, strings.TrimSpace(string(out)))
			}
			log.Debug("launch daemon already unloaded", "label", label)
		}
		if disable {
			if out, err := runner.Run(ctx, launchctlPath, "disable", target); err != nil {
				return fmt.Errorf("launchctl disable %s: %w: %s", target, err, strings.TrimSpace(string(out)))
			}
		}
	}
	return nil
}

// BootstrapLaunchDaemon enables a LaunchDaemon and non-destructively ensures it is
// loaded and running (bootstrap only if unloaded; kickstart without -k only if not running).
func BootstrapLaunchDaemon(
	ctx context.Context,
	runner CmdRunner,
	paths HostPaths,
	label string,
	logger *slog.Logger,
) error {
	log := defaultLogger(logger).With("func", "BootstrapLaunchDaemon")
	if runner == nil {
		return errors.New("command runner is required to bootstrap launch daemon")
	}
	if err := paths.Validate(); err != nil {
		return err
	}
	if err := validateLaunchdLabel(label); err != nil {
		return err
	}
	target := "system/" + label
	if out, err := runner.Run(ctx, launchctlPath, "enable", target); err != nil {
		return fmt.Errorf("launchctl enable %s: %w: %s", target, err, strings.TrimSpace(string(out)))
	}
	printOut, printErr := runner.Run(ctx, launchctlPath, "print", target)
	if printErr != nil {
		if out, err := runner.Run(ctx, launchctlPath, "bootstrap", "system", paths.PlistPath(label)); err != nil {
			return fmt.Errorf("launchctl bootstrap %s: %w: %s", target, err, strings.TrimSpace(string(out)))
		}
		log.Info("bootstrapped launch daemon", "label", label)
		return nil
	}
	if isLaunchdServiceRunning(printOut) {
		log.Debug("launch daemon already loaded and running", "label", label)
		return nil
	}
	if out, err := runner.Run(ctx, launchctlPath, "kickstart", target); err != nil {
		return fmt.Errorf("launchctl kickstart %s: %w: %s", target, err, strings.TrimSpace(string(out)))
	}
	log.Info("kickstarted idle launch daemon", "label", label)
	return nil
}

func isLaunchdServiceRunning(printOut []byte) bool {
	for line := range strings.SplitSeq(string(printOut), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "state = running" {
			return true
		}
	}
	return false
}
