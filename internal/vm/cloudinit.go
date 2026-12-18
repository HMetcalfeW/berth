package vm

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"berth.io/berth/internal/config"
)

const (
	hdiutilPath          = "/usr/bin/hdiutil"
	phaseANoncePrefix    = "BERTH_PHASE_A_OK="
	maxLocalVolumesPerVM = 24
	minNonceHexLen       = 16
	maxNonceHexLen       = 64
	maxExt4LabelLen      = 16
)

// GuestFile defines an extra file written into the guest filesystem during Phase A.
type GuestFile struct {
	Path    string
	Mode    string
	Content string
}

// PhaseAInputs supplies identity material, completion nonce, and optional extensions
// for the ephemeral NoCloud CIDATA seed image.
type PhaseAInputs struct {
	OperatorSSHPublicKey string
	GuestSSHHostPrivKey  string
	GuestSSHHostPubKey   string
	CompletionNonce      string
	GuestWireGuardConfig string
	ExtraFiles           []GuestFile
	PostCommands         []string
}

type cloudSSHKeys struct {
	ED25519Private string `yaml:"ed25519_private"`
	ED25519Public  string `yaml:"ed25519_public"`
}

type cloudConfigDoc struct {
	Users         []cloudUser    `yaml:"users"`
	SSHDeleteKeys bool           `yaml:"ssh_deletekeys"`
	SSHKeys       cloudSSHKeys   `yaml:"ssh_keys"`
	Growpart      cloudGrowpart  `yaml:"growpart"`
	ResizeRootfs  bool           `yaml:"resize_rootfs"`
	WriteFiles    []cloudFileDoc `yaml:"write_files"`
	RunCmd        []string       `yaml:"runcmd"`
}

type cloudUser struct {
	Name              string   `yaml:"name"`
	Shell             string   `yaml:"shell"`
	LockPasswd        bool     `yaml:"lock_passwd"`
	SSHAuthorizedKeys []string `yaml:"ssh_authorized_keys"`
}

type cloudGrowpart struct {
	Mode    string   `yaml:"mode"`
	Devices []string `yaml:"devices"`
}

type cloudFileDoc struct {
	Path        string `yaml:"path"`
	Permissions string `yaml:"permissions"`
	Content     string `yaml:"content"`
}

var randRead = rand.Read

// GenerateNonce returns a cryptographically random 32-character lowercase hex nonce.
func GenerateNonce() (string, error) {
	var raw [16]byte
	if _, err := randRead(raw[:]); err != nil {
		return "", fmt.Errorf("generate phase A nonce: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

// ValidatePhaseAInputs checks that all Phase A seed inputs are well-formed and safe.
func ValidatePhaseAInputs(in PhaseAInputs) error {
	if err := validateSingleLineSecret("operator SSH public key", in.OperatorSSHPublicKey); err != nil {
		return err
	}
	if strings.TrimSpace(in.GuestSSHHostPrivKey) == "" || strings.ContainsRune(in.GuestSSHHostPrivKey, '\x00') {
		return errors.New("guest SSH host private key must not be empty or contain NUL bytes")
	}
	if err := validateSingleLineSecret("guest SSH host public key", in.GuestSSHHostPubKey); err != nil {
		return err
	}
	if err := validateNonce(in.CompletionNonce); err != nil {
		return err
	}
	if strings.ContainsRune(in.GuestWireGuardConfig, '\x00') {
		return errors.New("guest WireGuard config must not contain NUL bytes")
	}
	if err := validateExtraFiles(in.ExtraFiles); err != nil {
		return err
	}
	for i, cmd := range in.PostCommands {
		if strings.TrimSpace(cmd) == "" || strings.ContainsRune(cmd, '\x00') {
			return fmt.Errorf("postCommands[%d] must not be empty or contain NUL bytes", i)
		}
	}
	return nil
}

func validateSingleLineSecret(label, val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return fmt.Errorf("%s must not be empty", label)
	}
	if strings.ContainsAny(trimmed, "\r\n") || hasControlChars(trimmed) {
		return fmt.Errorf("%s must be a single line without control characters", label)
	}
	return nil
}

func validateNonce(nonce string) error {
	if len(nonce) < minNonceHexLen || len(nonce) > maxNonceHexLen {
		return fmt.Errorf("completion nonce length %d must be between %d and %d hex chars",
			len(nonce), minNonceHexLen, maxNonceHexLen)
	}
	for i := range len(nonce) {
		c := nonce[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return fmt.Errorf("completion nonce %q must be lowercase hex", nonce)
		}
	}
	return nil
}

func validateExtraFiles(files []GuestFile) error {
	seen := make(map[string]struct{}, len(files))
	for i, f := range files {
		if !isCleanAbsPath(f.Path) || hasControlChars(f.Path) {
			return fmt.Errorf("extraFiles[%d].path %q must be a clean absolute path", i, f.Path)
		}
		if !isOctalMode4(f.Mode) {
			return fmt.Errorf("extraFiles[%d].mode %q must be a 4-digit octal mode", i, f.Mode)
		}
		if strings.ContainsRune(f.Content, '\x00') {
			return fmt.Errorf("extraFiles[%d].content must not contain NUL bytes", i)
		}
		if _, dup := seen[f.Path]; dup {
			return fmt.Errorf("extraFiles[%d].path %q is duplicated", i, f.Path)
		}
		seen[f.Path] = struct{}{}
	}
	return nil
}

func isOctalMode4(mode string) bool {
	if len(mode) != 4 {
		return false
	}
	for i := range 4 {
		if mode[i] < '0' || mode[i] > '7' {
			return false
		}
	}
	return true
}

// RenderPhaseAMetaData renders the NoCloud meta-data document for a Phase A boot.
func RenderPhaseAMetaData(spec *config.ClusterSpec, nonce string) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := validateNonce(nonce); err != nil {
		return "", err
	}
	return fmt.Sprintf("instance-id: berth-%s-%s\nlocal-hostname: %s\n",
		spec.Metadata.Name, nonce, spec.Metadata.Name), nil
}

// RenderPhaseAUserData renders the Ubuntu 24.04 ARM64 #cloud-config user-data
// including systemd link/network pinning, CIS sysctls, journald cap, local volume
// formatting, package installation, extra files, and the completion nonce script.
func RenderPhaseAUserData(spec *config.ClusterSpec, in PhaseAInputs) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidatePhaseAInputs(in); err != nil {
		return "", err
	}
	if len(spec.Kubernetes.LocalVolumes) > maxLocalVolumesPerVM {
		return "", fmt.Errorf("too many local volumes (%d > max %d)",
			len(spec.Kubernetes.LocalVolumes), maxLocalVolumesPerVM)
	}
	guestIP, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	files, err := buildPhaseAFiles(spec, in, guestIP.String())
	if err != nil {
		return "", err
	}
	return marshalCloudConfig(cloudConfigDoc{
		Users: []cloudUser{{
			Name:              "berth-op",
			Shell:             "/bin/bash",
			LockPasswd:        true,
			SSHAuthorizedKeys: []string{strings.TrimSpace(in.OperatorSSHPublicKey)},
		}},
		SSHDeleteKeys: false,
		SSHKeys: cloudSSHKeys{
			ED25519Private: in.GuestSSHHostPrivKey,
			ED25519Public:  strings.TrimSpace(in.GuestSSHHostPubKey),
		},
		Growpart:     cloudGrowpart{Mode: "auto", Devices: []string{"/"}},
		ResizeRootfs: true,
		WriteFiles:   files,
		RunCmd:       []string{"/usr/local/sbin/berth-phase-a.sh"},
	})
}

func marshalCloudConfig(doc cloudConfigDoc) (string, error) {
	var buf bytes.Buffer
	buf.WriteString("#cloud-config\n")
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return "", fmt.Errorf("encode phase A cloud-config: %w", err)
	}
	if err := enc.Close(); err != nil {
		return "", fmt.Errorf("finalize phase A cloud-config: %w", err)
	}
	return buf.String(), nil
}

func buildPhaseAFiles(spec *config.ClusterSpec, in PhaseAInputs, guestVPNIP string) ([]cloudFileDoc, error) {
	files := basePhaseAFiles(spec, guestVPNIP)
	if strings.TrimSpace(in.GuestWireGuardConfig) != "" {
		files = append(files, cloudFileDoc{
			Path:        "/etc/wireguard/wg0.conf",
			Permissions: "0600",
			Content:     in.GuestWireGuardConfig,
		})
	}
	usedPaths := make(map[string]struct{}, len(files)+len(in.ExtraFiles)+3)
	for _, f := range files {
		usedPaths[f.Path] = struct{}{}
	}
	usedPaths["/usr/local/sbin/berth-phase-a.sh"] = struct{}{}
	usedPaths["/etc/ssh/ssh_host_ed25519_key"] = struct{}{}
	usedPaths["/etc/ssh/ssh_host_ed25519_key.pub"] = struct{}{}
	for _, extra := range in.ExtraFiles {
		if _, dup := usedPaths[extra.Path]; dup {
			return nil, fmt.Errorf("extra file %q collides with reserved Phase A path", extra.Path)
		}
		usedPaths[extra.Path] = struct{}{}
		files = append(files, cloudFileDoc{
			Path:        extra.Path,
			Permissions: extra.Mode,
			Content:     extra.Content,
		})
	}
	files = append(files, cloudFileDoc{
		Path:        "/usr/local/sbin/berth-phase-a.sh",
		Permissions: "0700",
		Content:     renderPhaseAScript(spec, in),
	})
	return files, nil
}

func basePhaseAFiles(spec *config.ClusterSpec, guestVPNIP string) []cloudFileDoc {
	files := uplinkPhaseAFiles(spec.VM.MACAddress)
	return append(files, hardeningPhaseAFiles(guestVPNIP)...)
}

func uplinkPhaseAFiles(mac string) []cloudFileDoc {
	return []cloudFileDoc{
		{
			Path:        "/etc/systemd/network/10-berth-uplink.link",
			Permissions: "0644",
			Content:     fmt.Sprintf("[Match]\nMACAddress=%s\n\n[Link]\nName=eth0\n", mac),
		},
		{
			Path:        "/etc/systemd/network/20-berth-eth0.network",
			Permissions: "0644",
			Content:     fmt.Sprintf("[Match]\nMACAddress=%s\n\n[Network]\nDHCP=ipv4\nLinkLocalAddressing=no\n", mac),
		},
		{
			Path:        "/etc/cloud/cloud.cfg.d/99-disable-network-config.cfg",
			Permissions: "0644",
			Content:     "network: {config: disabled}\n",
		},
		{
			Path:        "/etc/systemd/system/systemd-networkd-wait-online.service.d/berth.conf",
			Permissions: "0644",
			Content:     "[Service]\nExecStart=\nExecStart=/usr/lib/systemd/systemd-networkd-wait-online --interface=eth0:routable\n",
		},
		{
			Path:        "/etc/systemd/journald.conf.d/berth.conf",
			Permissions: "0644",
			Content:     "[Journal]\nSystemMaxUse=256M\n",
		},
	}
}

func hardeningPhaseAFiles(guestVPNIP string) []cloudFileDoc {
	return []cloudFileDoc{
		{
			Path:        "/etc/sysctl.d/90-berth-cis.conf",
			Permissions: "0644",
			Content: strings.Join([]string{
				"vm.panic_on_oom=0",
				"vm.overcommit_memory=1",
				"kernel.panic=10",
				"kernel.panic_on_oops=1",
				"kernel.keys.root_maxkeys=1000000",
				"kernel.keys.root_maxbytes=25000000",
				"kernel.apparmor_restrict_unprivileged_userns=1",
				"net.ipv4.ip_forward=1",
				"net.ipv4.conf.all.rp_filter=0",
				"net.ipv4.conf.default.rp_filter=0",
				"-net.ipv4.conf.wg0.rp_filter=1",
				"-net.ipv4.conf.eth0.rp_filter=1",
				"net.ipv6.conf.all.disable_ipv6=1",
				"net.ipv6.conf.default.disable_ipv6=1",
				"-net.ipv6.conf.eth0.disable_ipv6=1",
				"net.ipv6.conf.all.accept_ra=0",
				"net.ipv6.conf.default.accept_ra=0",
				"",
			}, "\n"),
		},
		{
			Path:        "/etc/ssh/sshd_config.d/90-berth.conf",
			Permissions: "0600",
			Content:     renderSSHDHardeningConfig(guestVPNIP),
		},
		{
			Path:        "/etc/systemd/system/ssh.service.d/berth.conf",
			Permissions: "0644",
			Content:     "[Unit]\nRequires=wg-quick@wg0.service\nAfter=wg-quick@wg0.service\n",
		},
	}
}

func renderSSHDHardeningConfig(guestVPNIP string) string {
	return strings.Join([]string{
		"AddressFamily inet",
		"ListenAddress " + guestVPNIP,
		"Port 22",
		"HostKey /etc/ssh/ssh_host_ed25519_key",
		"AllowUsers berth-op",
		"PermitRootLogin no",
		"PasswordAuthentication no",
		"KbdInteractiveAuthentication no",
		"PubkeyAuthentication yes",
		"AllowTcpForwarding no",
		"AllowAgentForwarding no",
		"X11Forwarding no",
		"PermitTunnel no",
		"",
	}, "\n")
}

func renderPhaseAScript(spec *config.ClusterSpec, in PhaseAInputs) string {
	var b strings.Builder
	b.WriteString("#!/usr/bin/env bash\n")
	b.WriteString("set -euo pipefail\n")
	b.WriteString("export DEBIAN_FRONTEND=noninteractive\n")
	b.WriteString("tune2fs -m 1 \"$(findmnt -no SOURCE /)\"\n")
	b.WriteString("rm -f /etc/default/grub.d/kdump-tools.cfg\n")
	b.WriteString("sed -i 's/crashkernel=[^ \"]*//g' /etc/default/grub /etc/default/grub.d/*.cfg 2>/dev/null || true\n")
	b.WriteString("if command -v update-grub >/dev/null 2>&1; then update-grub; fi\n")
	b.WriteString("systemctl disable --now apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service || true\n")
	b.WriteString("systemctl mask apt-daily.timer apt-daily-upgrade.timer unattended-upgrades.service\n")
	writeAPTInstallCommands(&b, spec.VM.SnapshotURL)
	writeDisableResolvedCommands(&b)
	b.WriteString("systemctl disable --now ssh.socket || true\n")
	b.WriteString("systemctl mask ssh.socket\n")
	b.WriteString("rm -f /etc/netplan/50-cloud-init.yaml\n")
	b.WriteString("systemctl enable systemd-networkd.service\n")
	b.WriteString("update-initramfs -u\n")
	writeVolumeCommands(&b, spec.Kubernetes.LocalVolumes)
	b.WriteString("systemctl daemon-reload\n")
	b.WriteString("systemctl enable ssh.service chrony.service fstrim.timer\n")
	if strings.TrimSpace(in.GuestWireGuardConfig) != "" {
		b.WriteString("systemctl enable wg-quick@wg0.service\n")
	}
	b.WriteString("sysctl --system\n")
	for _, cmd := range in.PostCommands {
		b.WriteString(cmd)
		if !strings.HasSuffix(cmd, "\n") {
			b.WriteByte('\n')
		}
	}
	writePhaseAVerifyAndPoweroff(&b, spec.VM.MACAddress, in.CompletionNonce)
	return b.String()
}

func writeAPTInstallCommands(b *strings.Builder, snapshotURL string) {
	if snapshotURL != "" {
		sedExpr := "s|https\\?://ports.ubuntu.com/ubuntu-ports|" + sedEscapeReplacement(snapshotURL) + "|g"
		b.WriteString("test -f /etc/apt/sources.list.d/ubuntu.sources\n")
		fmt.Fprintf(b, "sed -i %s /etc/apt/sources.list.d/ubuntu.sources\n", shellSingleQuote(sedExpr))
		fmt.Fprintf(b, "grep -qF %s /etc/apt/sources.list.d/ubuntu.sources\n", shellSingleQuote(snapshotURL))
	}
	b.WriteString("apt-get -o DPkg::Lock::Timeout=120 update\n")
	b.WriteString("apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends \\\n")
	b.WriteString("  wireguard-tools chrony nftables conntrack \\\n")
	b.WriteString("  linux-tools-common linux-tools-virtual linux-tools-generic \"linux-tools-$(uname -r)\"\n")
}

func writeDisableResolvedCommands(b *strings.Builder) {
	b.WriteString("systemctl disable --now systemd-resolved.service || true\n")
	b.WriteString("systemctl mask systemd-resolved.service\n")
	b.WriteString("rm -f /etc/resolv.conf\n")
	b.WriteString("gw=\"$(ip route show default | awk '/default/ {print $3; exit}')\"\n")
	b.WriteString("test -n \"$gw\"\n")
	b.WriteString("printf 'nameserver %s\\n' \"$gw\" > /etc/resolv.conf\n")
	b.WriteString("chmod 0644 /etc/resolv.conf\n")
}

func writeVolumeCommands(b *strings.Builder, vols []config.LocalVolumeSpec) {
	if len(vols) == 0 {
		return
	}
	b.WriteString("udevadm settle\n")
	b.WriteString("root_dev=\"$(readlink -f \"$(findmnt -no SOURCE /)\")\"\n")
	b.WriteString("root_pk=\"$(lsblk -no PKNAME \"$root_dev\" | head -n 1)\"\n")
	b.WriteString("root_disk=\"\"\n")
	b.WriteString("if [ -n \"$root_pk\" ]; then root_disk=\"/dev/$root_pk\"; fi\n")
	for i, vol := range vols {
		byID := fmt.Sprintf("/dev/disk/by-id/virtio-berth-vol-%d", i)
		label := fsLabelForVolume(vol.Name)
		mountPath := config.EffectiveVolumeMountPath(vol)
		opts := formatVolumeMountOptions(vol.MountOptions)
		fstabLine := fmt.Sprintf("LABEL=%s %s ext4 %s 0 2", label, mountPath, opts)
		fmt.Fprintf(b, "test -b %s\n", shellSingleQuote(byID))
		fmt.Fprintf(b, "vol_dev=\"$(readlink -f %s)\"\n", shellSingleQuote(byID))
		b.WriteString("test -n \"$vol_dev\" && test \"$vol_dev\" != \"$root_dev\" && test \"$vol_dev\" != \"$root_disk\"\n")
		b.WriteString("rc=0\n")
		b.WriteString("blkid -p \"$vol_dev\" >/dev/null 2>&1 || rc=$?\n")
		b.WriteString("if [ \"$rc\" -ne 2 ]; then echo \"refusing to format volume $vol_dev (blkid rc=$rc)\" >&2; exit 1; fi\n")
		fmt.Fprintf(b, "mkfs.ext4 -m 1 -L %s \"$vol_dev\"\n", shellSingleQuote(label))
		fmt.Fprintf(b, "mkdir -p %s\n", shellSingleQuote(mountPath))
		fmt.Fprintf(b, "printf '%%s\\n' %s >> /etc/fstab\n", shellSingleQuote(fstabLine))
		fmt.Fprintf(b, "mount %s\n", shellSingleQuote(mountPath))
	}
}

func formatVolumeMountOptions(opts []string) string {
	var extra []string
	for _, o := range opts {
		switch o {
		case "defaults", "nofail", "nodev", "nosuid", "noexec":
			continue
		default:
			extra = append(extra, o)
		}
	}
	extra = append(extra, "nodev", "nosuid", "noexec")
	return strings.Join(extra, ",")
}

func writePhaseAVerifyAndPoweroff(b *strings.Builder, pinnedMAC, nonce string) {
	b.WriteString("for bin in nft wg bpftool conntrack chronyd; do command -v \"$bin\" >/dev/null; done\n")
	b.WriteString("bpftool version >/dev/null\n")
	b.WriteString("test -f /run/cloud-init/status.json\n")
	b.WriteString("/usr/bin/python3 -c 'import json,sys; d=json.load(open(\"/run/cloud-init/status.json\")).get(\"v1\",{}); errs=[e for k in (\"init-local\",\"init\",\"modules-config\") for e in d.get(k,{}).get(\"errors\",[])]; sys.exit(1 if errs else 0)'\n")
	fmt.Fprintf(b, "matched_ifaces=\"$(ip -o link show | awk -v mac=%s 'tolower($0) ~ (\"link/ether \" mac \" \") {sub(/:$/, \"\", $2); print $2}')\"\n",
		shellSingleQuote(strings.ToLower(pinnedMAC)))
	b.WriteString("test -n \"$matched_ifaces\"\n")
	b.WriteString("test \"$(printf '%s\\n' \"$matched_ifaces\" | wc -l)\" -eq 1\n")
	b.WriteString("test -f /etc/systemd/network/10-berth-uplink.link\n")
	b.WriteString("touch /etc/cloud/cloud-init.disabled\n")
	fmt.Fprintf(b, "if [ -w /dev/hvc0 ]; then printf '%s%s\\n' > /dev/hvc0; else printf '%s%s\\n' > /dev/ttyAMA0; fi\n",
		phaseANoncePrefix, nonce, phaseANoncePrefix, nonce)
	b.WriteString("sync\n")
	b.WriteString("systemctl poweroff\n")
}

func fsLabelForVolume(name string) string {
	candidate := "berth-" + name
	if len(candidate) <= maxExt4LabelLen {
		return candidate
	}
	sum := sha256.Sum256([]byte(name))
	return "b-" + hex.EncodeToString(sum[:7])
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func sedEscapeReplacement(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `&`, `\&`, `|`, `\|`)
	return r.Replace(s)
}

// BuildCIDATAISO writes meta-data and user-data into seedDir, builds a NoCloud
// CIDATA ISO via /usr/bin/hdiutil, verifies both files occupy the ISO root, and
// applies 0400 _berth custody on the resulting ISO.
func BuildCIDATAISO(
	ctx context.Context,
	runner CmdRunner,
	seedDir, isoPath, metaData, userData string,
	ids HostIdentity,
	chown ChownFunc,
) error {
	if runner == nil {
		return errors.New("command runner is required to build CIDATA ISO")
	}
	if !isCleanAbsPath(seedDir) || !isCleanAbsPath(isoPath) {
		return fmt.Errorf("seedDir %q and isoPath %q must be clean absolute paths", seedDir, isoPath)
	}
	if strings.TrimSpace(metaData) == "" || strings.TrimSpace(userData) == "" {
		return errors.New("meta-data and user-data must not be empty")
	}
	if err := WriteFileAtomic(filepath.Join(seedDir, "meta-data"), []byte(metaData), 0o600); err != nil {
		return fmt.Errorf("write meta-data: %w", err)
	}
	if err := WriteFileAtomic(filepath.Join(seedDir, "user-data"), []byte(userData), 0o600); err != nil {
		return fmt.Errorf("write user-data: %w", err)
	}
	out, err := runner.Run(ctx, hdiutilPath,
		"makehybrid", "-iso", "-joliet", "-iso-volume-name", "CIDATA",
		"-o", isoPath, seedDir,
	)
	if err != nil {
		return fmt.Errorf("hdiutil makehybrid failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := verifyCIDATAEntries(ctx, runner, isoPath); err != nil {
		return err
	}
	return applyFileCustody(isoPath, 0o400, ids.ServiceUID, ids.WheelGID, chown)
}

func verifyCIDATAEntries(ctx context.Context, runner CmdRunner, isoPath string) error {
	out, err := runner.Run(ctx, tarPath, "-tf", isoPath)
	if err != nil {
		return fmt.Errorf("verify CIDATA ISO entries: %w: %s", err, strings.TrimSpace(string(out)))
	}
	var hasMeta, hasUser bool
	for line := range strings.SplitSeq(string(out), "\n") {
		entry := strings.TrimPrefix(strings.TrimSpace(line), "./")
		switch entry {
		case "meta-data":
			hasMeta = true
		case "user-data":
			hasUser = true
		}
	}
	if !hasMeta || !hasUser {
		return fmt.Errorf("CIDATA ISO %q missing root files (meta-data=%t, user-data=%t)", isoPath, hasMeta, hasUser)
	}
	return nil
}

// CheckConsoleNonce checks whether consoleLogPath contains an exact
// BERTH_PHASE_A_OK=<nonce> completion line without 64 KiB line or total-size truncation.
func CheckConsoleNonce(consoleLogPath, nonce string) (bool, error) {
	if err := validateNonce(nonce); err != nil {
		return false, err
	}
	f, _, err := openRegularNoFollow(consoleLogPath)
	if err != nil {
		return false, err
	}
	defer func() { _ = f.Close() }()

	expected := phaseANoncePrefix + nonce
	reader := bufio.NewReader(f)
	for {
		line, readErr := reader.ReadString('\n')
		if readErr != nil && !errors.Is(readErr, io.EOF) {
			return false, fmt.Errorf("read console log %q: %w", consoleLogPath, readErr)
		}
		trimmed := strings.TrimSpace(strings.TrimRight(line, "\r\n"))
		if trimmed == expected {
			return true, nil
		}
		if errors.Is(readErr, io.EOF) {
			return false, nil
		}
	}
}

// WaitForPhaseANonce polls consoleLogPath until BERTH_PHASE_A_OK=<nonce> appears
// or the bounded deadline expires. Defaults to DefaultPhaseATimeout (15 minutes).
func WaitForPhaseANonce(
	ctx context.Context,
	consoleLogPath, nonce string,
	timeout, pollInterval time.Duration,
	clk Clock,
) error {
	if err := validateNonce(nonce); err != nil {
		return err
	}
	if !isCleanAbsPath(consoleLogPath) {
		return fmt.Errorf("console log path %q must be a clean absolute path", consoleLogPath)
	}
	if timeout <= 0 {
		timeout = DefaultPhaseATimeout
	}
	if pollInterval <= 0 {
		pollInterval = defaultPollPeriod
	}
	if clk == nil {
		clk = RealClock{}
	}
	deadline := clk.Now().Add(timeout)
	for {
		found, err := CheckConsoleNonce(consoleLogPath, nonce)
		if err == nil && found {
			return nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if !clk.Now().Before(deadline) {
			return fmt.Errorf("%w: timed out after %s waiting for %s%s",
				ErrPhaseANonceMissing, timeout, phaseANoncePrefix, nonce)
		}
		if err := clk.Sleep(ctx, pollInterval); err != nil {
			return fmt.Errorf("%w: %w", ErrPhaseANonceMissing, err)
		}
	}
}
