package verify

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"berth.io/berth/internal/transport"
	"berth.io/berth/internal/vm"
)

const (
	nameVH0 = "Host custody and spec/daemon hygiene"
	nameVH1 = "Headless vfkit single-NIC and zero-mount confinement"
	nameVH2 = "LaunchDaemons running and WireGuard utun active"
)

func (v *Verifier) checkVH0() CheckResult {
	paths := v.vmPaths()
	ids, err := v.resolveExpectedIdentity()
	if err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyDirCustody(paths.StateDir, 0o710, ids.RootUID, ids.ServiceGID); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyDirCustody(paths.VMDir(), 0o750, ids.RootUID, ids.ServiceGID); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyFileCustody(paths.ClusterSpecPath(), 0o600, ids.RootUID, ids.WheelGID); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if _, err := v.loadClusterSpec(paths.ClusterSpecPath()); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyFileCustody(paths.OperatorSSHKeyPath(), 0o400, ids.RootUID, ids.WheelGID); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyLaunchDaemonPlists(paths, ids); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyOptionalHostArtifacts(v.transportPaths(), ids); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyAbsent(paths.PhaseADir, "lingering Phase A staging directory"); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	if err := v.verifyAbsent(paths.VMInhibitPath(), "persistent vm-inhibit marker"); err != nil {
		return failResult(GateVH0, nameVH0, err)
	}
	return passResult(GateVH0, nameVH0, "host custody, canonical spec, plists, and markers verified")
}

func (v *Verifier) verifyOptionalHostArtifacts(p transport.Paths, ids vm.HostIdentity) error {
	if err := v.verifyOptionalSudoers(p.HostSudoers, ids); err != nil {
		return err
	}
	return v.verifyOptionalBerthBinary(p.HostBerthBin, ids)
}

func (v *Verifier) verifyOptionalSudoers(path string, ids vm.HostIdentity) error {
	info, err := v.stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat host sudoers %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("host sudoers %q must be a regular file", path)
	}
	if got := info.Mode().Perm(); got != 0o440 {
		return fmt.Errorf("host sudoers %q mode %04o != expected 0440", path, got)
	}
	return v.verifyOwnership(path, info, ids.RootUID, ids.WheelGID)
}

func (v *Verifier) verifyOptionalBerthBinary(path string, ids vm.HostIdentity) error {
	info, err := v.stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stat berth binary %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("berth binary %q must be a regular file", path)
	}
	if got := info.Mode().Perm(); got&0o022 != 0 {
		return fmt.Errorf("berth binary %q has group/world-writable mode %04o", path, got)
	}
	if !v.CheckOwnership {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("cannot inspect uid ownership of %q", path)
	}
	if st.Uid != ids.RootUID {
		return fmt.Errorf("berth binary %q owned by uid %d, want %d", path, st.Uid, ids.RootUID)
	}
	return nil
}

func (v *Verifier) verifyDirCustody(path string, want os.FileMode, wantUID, wantGID uint32) error {
	info, err := v.stat(path)
	if err != nil {
		return fmt.Errorf("stat directory %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("path %q must be a real directory", path)
	}
	if got := info.Mode().Perm(); got != want {
		return fmt.Errorf("directory %q mode %04o != expected %04o", path, got, want)
	}
	return v.verifyOwnership(path, info, wantUID, wantGID)
}

func (v *Verifier) verifyFileCustody(path string, want os.FileMode, wantUID, wantGID uint32) error {
	info, err := v.stat(path)
	if err != nil {
		return fmt.Errorf("stat file %q: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("path %q must be a regular file", path)
	}
	if got := info.Mode().Perm(); got != want {
		return fmt.Errorf("file %q mode %04o != expected %04o", path, got, want)
	}
	return v.verifyOwnership(path, info, wantUID, wantGID)
}

func (v *Verifier) verifyOwnership(path string, info os.FileInfo, wantUID, wantGID uint32) error {
	if !v.CheckOwnership {
		return nil
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st == nil {
		return fmt.Errorf("cannot inspect uid/gid ownership of %q", path)
	}
	if st.Uid != wantUID || st.Gid != wantGID {
		return fmt.Errorf("path %q owned by %d:%d, want %d:%d", path, st.Uid, st.Gid, wantUID, wantGID)
	}
	return nil
}

func (v *Verifier) verifyAbsent(path, label string) error {
	_, err := v.stat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("check absence of %s %q: %w", label, path, err)
	}
	return fmt.Errorf("%s %q must not exist", label, path)
}

func (v *Verifier) verifyLaunchDaemonPlists(paths vm.HostPaths, ids vm.HostIdentity) error {
	labels := []string{vm.ServiceLabelVM, vm.ServiceLabelPF, vm.ServiceLabelWG}
	for _, label := range labels {
		plistPath := paths.PlistPath(label)
		if err := v.verifyFileCustody(plistPath, 0o644, ids.RootUID, ids.WheelGID); err != nil {
			return err
		}
		data, err := v.readFile(plistPath)
		if err != nil {
			return fmt.Errorf("read plist %q: %w", plistPath, err)
		}
		if err := validatePlistXML(data, label); err != nil {
			return fmt.Errorf("validate plist %q: %w", plistPath, err)
		}
	}
	return nil
}

func validatePlistXML(data []byte, expectedLabel string) error {
	dec := xml.NewDecoder(bytes.NewReader(data))
	var sawPlist bool
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("invalid XML: %w", err)
		}
		if start, ok := tok.(xml.StartElement); ok && start.Name.Local == "plist" {
			sawPlist = true
		}
	}
	if !sawPlist {
		return errors.New("missing <plist> root element")
	}
	content := string(data)
	if !strings.Contains(content, "<string>"+expectedLabel+"</string>") {
		return fmt.Errorf("plist missing expected label %q", expectedLabel)
	}
	if expectedLabel == vm.ServiceLabelVM && !strings.Contains(content, "<key>ExitTimeOut</key>") {
		return errors.New("io.berth.vm plist missing ExitTimeOut key")
	}
	return nil
}

type vfkitProcess struct {
	user string
	pid  string
	args []string
}

func (v *Verifier) checkVH1(ctx context.Context) CheckResult {
	paths := v.vmPaths()
	res, err := v.runner().Run(ctx, transport.CmdSpec{
		Name: v.psBin(),
		Args: []string{"-axo", "user=,pid=,args="},
	})
	if err != nil {
		return failResult(GateVH1, nameVH1, fmt.Errorf("query running processes: %w", err))
	}
	procs := findVFKitProcesses(string(res.Stdout))
	if len(procs) != 1 {
		return failResult(GateVH1, nameVH1, fmt.Errorf("expected exactly 1 running vfkit process, found %d", len(procs)))
	}
	proc := procs[0]
	if proc.user != vm.DefaultServiceUser {
		return failResult(GateVH1, nameVH1, fmt.Errorf("vfkit PID %s runs as %q, want %q", proc.pid, proc.user, vm.DefaultServiceUser))
	}
	if err := validateVFKitCmdArgs(proc.args); err != nil {
		return failResult(GateVH1, nameVH1, err)
	}
	if err := v.verifySocketFile(paths.VFKitSocketPath()); err != nil {
		return failResult(GateVH1, nameVH1, err)
	}
	return passResult(GateVH1, nameVH1, fmt.Sprintf("vfkit pid=%s user=%s single-NIC zero-mount S_IFSOCK verified", proc.pid, proc.user))
}

func findVFKitProcesses(psOut string) []vfkitProcess {
	var found []vfkitProcess
	for _, rawLine := range strings.Split(psOut, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 3 {
			continue
		}
		if filepath.Base(fields[2]) != "vfkit" {
			continue
		}
		found = append(found, vfkitProcess{
			user: fields[0],
			pid:  fields[1],
			args: fields[3:],
		})
	}
	return found
}

func validateVFKitCmdArgs(args []string) error {
	var netCount int
	var sawEFIBoot bool
	for _, arg := range args {
		if strings.Contains(arg, "virtio-fs") || strings.Contains(arg, "rosetta") {
			return fmt.Errorf("vfkit has forbidden host mount device %q", arg)
		}
		if arg == "--nested" || strings.HasPrefix(arg, "--nested=") {
			return errors.New("vfkit must not enable --nested virtualization")
		}
		if strings.HasPrefix(arg, "virtio-net") {
			netCount++
			if !strings.HasPrefix(arg, "virtio-net,nat") {
				return fmt.Errorf("vfkit network device %q must use virtio-net,nat", arg)
			}
		}
		if strings.Contains(arg, "efi,variable-store=") || strings.Contains(arg, "efi-vars.bin") {
			sawEFIBoot = true
			if strings.Contains(arg, ",create") {
				return fmt.Errorf("steady-state vfkit must not pass ,create on EFI store (%q)", arg)
			}
		}
	}
	if netCount != 1 {
		return fmt.Errorf("vfkit must configure exactly 1 virtio-net,nat device, found %d", netCount)
	}
	if !sawEFIBoot {
		return errors.New("vfkit missing efi,variable-store bootloader configuration")
	}
	return nil
}

func (v *Verifier) verifySocketFile(path string) error {
	info, err := v.stat(path)
	if err != nil {
		return fmt.Errorf("stat vfkit socket %q: %w", path, err)
	}
	if info.Mode()&os.ModeType != os.ModeSocket {
		return fmt.Errorf("vfkit socket %q has mode %s, want S_IFSOCK", path, info.Mode())
	}
	return nil
}

func (v *Verifier) checkVH2(ctx context.Context) CheckResult {
	p := v.transportPaths()
	for _, label := range []string{vm.ServiceLabelVM, vm.ServiceLabelPF, vm.ServiceLabelWG} {
		if err := v.verifyLaunchDaemonRunning(ctx, label); err != nil {
			return failResult(GateVH2, nameVH2, err)
		}
	}
	utunData, err := v.readFile(p.WGUtun)
	if err != nil {
		return failResult(GateVH2, nameVH2, fmt.Errorf("read %q: %w", p.WGUtun, err))
	}
	utun := strings.TrimSpace(string(utunData))
	if err := transport.ValidateUtunName(utun); err != nil {
		return failResult(GateVH2, nameVH2, fmt.Errorf("published wg.utun: %w", err))
	}
	if err := v.verifyHostWGInterface(ctx, p, utun); err != nil {
		return failResult(GateVH2, nameVH2, err)
	}
	return passResult(GateVH2, nameVH2, "io.berth.{vm,pf,wg} running and WireGuard "+utun+" active")
}

func (v *Verifier) verifyLaunchDaemonRunning(ctx context.Context, label string) error {
	target := "system/" + label
	res, err := v.runner().Run(ctx, transport.CmdSpec{
		Name: v.launchctlBin(),
		Args: []string{"print", target},
	})
	if err != nil {
		return fmt.Errorf("launchctl print %s: %w", target, err)
	}
	for _, line := range strings.Split(string(res.Stdout), "\n") {
		if strings.TrimSpace(line) == "state = running" {
			return nil
		}
	}
	return fmt.Errorf("launch daemon %s is loaded but not running", target)
}

func (v *Verifier) verifyHostWGInterface(ctx context.Context, p transport.Paths, utun string) error {
	res, err := v.runner().Run(ctx, transport.CmdSpec{
		Name: p.WGBin,
		Args: []string{"show", utun, "dump"},
	})
	if err != nil {
		return fmt.Errorf("wg show %s dump: %w", utun, err)
	}
	dump, err := transport.ParseWGDump(string(res.Stdout))
	if err != nil {
		return fmt.Errorf("parse wg show %s dump: %w", utun, err)
	}
	if len(dump.Peers) != 1 {
		return fmt.Errorf("host WireGuard %s has %d peers, want 1 guest peer", utun, len(dump.Peers))
	}
	peer := dump.Peers[0]
	if len(peer.AllowedIPs) == 0 {
		return fmt.Errorf("host WireGuard %s guest peer missing AllowedIPs", utun)
	}
	if peer.PersistentKeepalive != "25" {
		return fmt.Errorf("host WireGuard %s PersistentKeepalive=%q, want 25", utun, peer.PersistentKeepalive)
	}
	if peer.LatestHandshake <= 0 {
		return fmt.Errorf("host WireGuard %s has no completed handshake with guest peer", utun)
	}
	pubData, err := v.readFile(p.GuestWGPublicKey)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read guest wg public key %q: %w", p.GuestWGPublicKey, err)
	}
	if err == nil {
		wantPub := strings.TrimSpace(string(pubData))
		if wantPub != "" && peer.PublicKey != wantPub {
			return fmt.Errorf("host WireGuard %s peer key %q != expected guest key %q", utun, peer.PublicKey, wantPub)
		}
	}
	return nil
}
