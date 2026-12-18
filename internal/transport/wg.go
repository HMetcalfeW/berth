package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"berth.io/berth/internal/config"
)

const (
	wireGuardKeepaliveSeconds = 25
	defaultWGPollInterval     = 250 * time.Millisecond
	defaultWGPFReadyTimeout   = 60 * time.Second
	defaultWGUAPITimeout      = 15 * time.Second
	wgStopGracePeriod         = 2 * time.Second
)

// WGDumpPeer represents one peer row from `wg show <iface> dump`.
type WGDumpPeer struct {
	PublicKey           string
	Endpoint            string
	AllowedIPs          []string
	LatestHandshake     int64
	TransferRx          int64
	TransferTx          int64
	PersistentKeepalive string
}

// WGDump represents parsed output from `wg show <iface> dump` (never retaining
// interface private keys).
type WGDump struct {
	PublicKey  string
	ListenPort int
	Peers      []WGDumpPeer
}

// ValidateWGKey verifies that key is a standard base64-encoded 32-byte non-zero
// WireGuard key without whitespace.
func ValidateWGKey(key string) error {
	if key == "" || strings.TrimSpace(key) != key || strings.ContainsAny(key, " \t\r\n") {
		return errors.New("WireGuard key must be non-empty without whitespace")
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return fmt.Errorf("WireGuard key invalid base64: %w", err)
	}
	if len(raw) != 32 {
		return fmt.Errorf("WireGuard key decoded length %d must be 32 bytes", len(raw))
	}
	var allZero byte
	for _, b := range raw {
		allZero |= b
	}
	if allZero == 0 {
		return errors.New("WireGuard key must not be all zeros")
	}
	return nil
}

// ValidateUtunName verifies that name is a Darwin utun interface such as utun7.
func ValidateUtunName(name string) error {
	if !utunNamePattern.MatchString(name) {
		return fmt.Errorf("invalid utun interface name %q", name)
	}
	return nil
}

// RenderHostWGConf renders the `wg setconf` configuration for the macOS host
// wireguard-go interface, omitting Endpoint when no live VM lease is resolved.
func RenderHostWGConf(spec *config.ClusterSpec, hostPrivateKey, guestPublicKey string, vmIP netip.Addr) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidateWGKey(hostPrivateKey); err != nil {
		return "", fmt.Errorf("host private key: %w", err)
	}
	if err := ValidateWGKey(guestPublicKey); err != nil {
		return "", fmt.Errorf("guest public key: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "PrivateKey = %s\n\n", hostPrivateKey)
	b.WriteString("[Peer]\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", guestPublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s/32, %s\n", guestVPN, spec.Network.VIPPoolCIDR)
	fmt.Fprintf(&b, "PersistentKeepalive = %d\n", wireGuardKeepaliveSeconds)
	if vmIP.IsValid() {
		if !vmIP.Is4() {
			return "", fmt.Errorf("VM endpoint %s must be IPv4", vmIP)
		}
		fmt.Fprintf(&b, "Endpoint = %s:%d\n", vmIP, WireGuardPort)
	}
	return b.String(), nil
}

// RenderGuestWGConf renders guest /etc/wireguard/wg0.conf. When ingressOpen is
// false, ONLY the host .254 operator peer is emitted; enrolled spec.Network.Peers
// are included exclusively when ingressOpen is true.
func RenderGuestWGConf(spec *config.ClusterSpec, guestPrivateKey, hostPublicKey string, ingressOpen bool) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidateWGKey(guestPrivateKey); err != nil {
		return "", fmt.Errorf("guest private key: %w", err)
	}
	if err := ValidateWGKey(hostPublicKey); err != nil {
		return "", fmt.Errorf("host public key: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return "", err
	}
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return "", err
	}
	vpnPrefix, err := netip.ParsePrefix(spec.Network.VPNCIDR)
	if err != nil {
		return "", err
	}

	var b strings.Builder
	b.WriteString("[Interface]\n")
	fmt.Fprintf(&b, "Address = %s/%d\n", guestVPN, vpnPrefix.Bits())
	fmt.Fprintf(&b, "ListenPort = %d\n", WireGuardPort)
	fmt.Fprintf(&b, "MTU = %d\n", spec.WireGuardMTU())
	fmt.Fprintf(&b, "PrivateKey = %s\n", guestPrivateKey)
	b.WriteString("\n[Peer]\n# berth-host-operator\n")
	fmt.Fprintf(&b, "PublicKey = %s\n", hostPublicKey)
	fmt.Fprintf(&b, "AllowedIPs = %s/32\n", hostVPN)

	if ingressOpen {
		for _, peer := range spec.Network.Peers {
			fmt.Fprintf(&b, "\n[Peer]\n# %s\n", peer.Name)
			fmt.Fprintf(&b, "PublicKey = %s\n", peer.PublicKey)
			fmt.Fprintf(&b, "AllowedIPs = %s\n", peer.Address)
		}
	}
	return b.String(), nil
}

// RenderGuestPeerReplacePayload renders the line-oriented stdin payload consumed
// by guest `/usr/local/libexec/berth-maint wg-peer-replace`.
func RenderGuestPeerReplacePayload(spec *config.ClusterSpec, hostPublicKey string, ingressOpen bool) (string, error) {
	if spec == nil {
		return "", errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return "", fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidateWGKey(hostPublicKey); err != nil {
		return "", fmt.Errorf("host public key: %w", err)
	}
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s/32\n", hostPublicKey, hostVPN)
	if ingressOpen {
		for _, peer := range spec.Network.Peers {
			fmt.Fprintf(&b, "%s %s\n", peer.PublicKey, peer.Address)
		}
	}
	return b.String(), nil
}

// ExpectedWGPeers returns the exact public-key -> AllowedIPs map expected on
// guest wg0 for the given spec and ingress state.
func ExpectedWGPeers(spec *config.ClusterSpec, hostPublicKey string, ingressOpen bool) (map[string][]string, error) {
	if spec == nil {
		return nil, errors.New("cluster spec must not be nil")
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cluster spec: %w", err)
	}
	if err := ValidateWGKey(hostPublicKey); err != nil {
		return nil, fmt.Errorf("host public key: %w", err)
	}
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return nil, err
	}
	expected := map[string][]string{
		hostPublicKey: {hostVPN.String() + "/32"},
	}
	if ingressOpen {
		for _, peer := range spec.Network.Peers {
			if _, exists := expected[peer.PublicKey]; exists {
				return nil, fmt.Errorf("duplicate WireGuard peer public key %q", peer.PublicKey)
			}
			expected[peer.PublicKey] = []string{peer.Address}
		}
	}
	return expected, nil
}

// ParseWGDump parses tab-delimited `wg show <iface> dump` output without
// retaining the interface private key column.
func ParseWGDump(output string) (*WGDump, error) {
	var lines []string
	for _, raw := range strings.Split(output, "\n") {
		if strings.TrimSpace(raw) != "" {
			lines = append(lines, raw)
		}
	}
	if len(lines) == 0 {
		return nil, errors.New("wg show dump output is empty")
	}
	ifaceFields := strings.Split(lines[0], "\t")
	if len(ifaceFields) != 4 {
		return nil, fmt.Errorf("wg dump interface line has %d fields, want 4", len(ifaceFields))
	}
	if err := ValidateWGKey(ifaceFields[1]); err != nil {
		return nil, fmt.Errorf("wg dump interface public key: %w", err)
	}
	port, err := strconv.Atoi(ifaceFields[2])
	if err != nil || port < 0 || port > 65535 {
		return nil, fmt.Errorf("wg dump invalid listen port %q", ifaceFields[2])
	}
	dump := &WGDump{
		PublicKey:  ifaceFields[1],
		ListenPort: port,
	}
	for i, line := range lines[1:] {
		peer, err := parseWGDumpPeer(line, i+2)
		if err != nil {
			return nil, err
		}
		dump.Peers = append(dump.Peers, peer)
	}
	return dump, nil
}

func parseWGDumpPeer(line string, lineNum int) (WGDumpPeer, error) {
	fields := strings.Split(line, "\t")
	if len(fields) != 8 {
		return WGDumpPeer{}, fmt.Errorf("wg dump line %d has %d fields, want 8", lineNum, len(fields))
	}
	if err := ValidateWGKey(fields[0]); err != nil {
		return WGDumpPeer{}, fmt.Errorf("wg dump line %d peer key: %w", lineNum, err)
	}
	handshake, err := strconv.ParseInt(fields[4], 10, 64)
	if err != nil {
		return WGDumpPeer{}, fmt.Errorf("wg dump line %d latest handshake: %w", lineNum, err)
	}
	rx, err := strconv.ParseInt(fields[5], 10, 64)
	if err != nil {
		return WGDumpPeer{}, fmt.Errorf("wg dump line %d transfer rx: %w", lineNum, err)
	}
	tx, err := strconv.ParseInt(fields[6], 10, 64)
	if err != nil {
		return WGDumpPeer{}, fmt.Errorf("wg dump line %d transfer tx: %w", lineNum, err)
	}
	var allowed []string
	if fields[3] != "" && fields[3] != "(none)" {
		for _, rawCIDR := range strings.Split(fields[3], ",") {
			cidr := strings.TrimSpace(rawCIDR)
			if cidr != "" {
				allowed = append(allowed, cidr)
			}
		}
	}
	return WGDumpPeer{
		PublicKey:           fields[0],
		Endpoint:            fields[2],
		AllowedIPs:          allowed,
		LatestHandshake:     handshake,
		TransferRx:          rx,
		TransferTx:          tx,
		PersistentKeepalive: fields[7],
	}, nil
}

// VerifyWGDump asserts that dump contains the exact expected peer public keys
// and AllowedIPs sets, failing on any missing, extra, or widened peer.
func VerifyWGDump(dump *WGDump, expected map[string][]string) error {
	if dump == nil {
		return errors.New("wg dump must not be nil")
	}
	actual := make(map[string][]string, len(dump.Peers))
	for _, peer := range dump.Peers {
		if _, dup := actual[peer.PublicKey]; dup {
			return fmt.Errorf("wg dump contains duplicate peer %q", peer.PublicKey)
		}
		norm := append([]string(nil), peer.AllowedIPs...)
		slices.Sort(norm)
		actual[peer.PublicKey] = norm
	}
	for pub := range actual {
		if _, ok := expected[pub]; !ok {
			return fmt.Errorf("wg dump contains unexpected peer %q", pub)
		}
	}
	for pub, wantIPs := range expected {
		gotIPs, ok := actual[pub]
		if !ok {
			return fmt.Errorf("wg dump missing expected peer %q", pub)
		}
		wantNorm := append([]string(nil), wantIPs...)
		slices.Sort(wantNorm)
		if !slices.Equal(gotIPs, wantNorm) {
			return fmt.Errorf("wg dump peer %q AllowedIPs mismatch: got %v, want %v", pub, gotIPs, wantNorm)
		}
	}
	return nil
}

// WGSupervisor implements the io.berth.wg (wg-exec) host wireguard-go supervisor.
type WGSupervisor struct {
	Paths          Paths
	Runner         CmdRunner
	Starter        ProcessStarter
	Logger         *slog.Logger
	PollInterval   time.Duration
	PFReadyTimeout time.Duration
	UAPITimeout    time.Duration
}

// NewWGSupervisor builds a WGSupervisor for managing host wireguard-go on macOS.
func NewWGSupervisor(paths Paths, runner CmdRunner, starter ProcessStarter, logger *slog.Logger) *WGSupervisor {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if starter == nil {
		starter = OSCmdRunner{}
	}
	return &WGSupervisor{
		Paths:          paths.withDefaults(),
		Runner:         runner,
		Starter:        starter,
		Logger:         defaultLogger(logger),
		PollInterval:   defaultWGPollInterval,
		PFReadyTimeout: defaultWGPFReadyTimeout,
		UAPITimeout:    defaultWGUAPITimeout,
	}
}

// Run supervises foreground wireguard-go: waits for 3-condition PF readiness,
// spawns wireguard-go -f utun, polls UAPI readiness, configures wg setconf,
// ifconfig, and kernel routes, atomically publishes wg.utun, and cleans up on exit.
func (s *WGSupervisor) Run(ctx context.Context) error {
	log := defaultLogger(s.Logger).With("func", "WGSupervisor.Run")
	p := s.Paths.withDefaults()
	spec, hostPriv, guestPub, err := loadWGSupervisorInputs(p)
	if err != nil {
		return err
	}
	if err := s.waitPF(ctx, p); err != nil {
		return err
	}
	if err := prepareUtunFiles(p); err != nil {
		return err
	}
	proc, err := s.startWireGuardGo(ctx, p)
	if err != nil {
		return err
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- proc.Wait()
		close(waitCh)
	}()

	utun, err := s.configureAndPublish(ctx, p, spec, hostPriv, guestPub, waitCh)
	defer s.cleanupWG(p, spec)
	if err != nil {
		stopProcess(log, proc, waitCh)
		return err
	}
	log.Info("wireguard-go interface ready and published", "utun", utun)

	select {
	case <-ctx.Done():
		log.Info("stopping wireguard-go on context cancellation", "utun", utun)
		stopProcess(log, proc, waitCh)
		return nil
	case exitErr := <-waitCh:
		if exitErr != nil {
			return fmt.Errorf("wireguard-go exited unexpectedly: %w", exitErr)
		}
		return errors.New("wireguard-go exited unexpectedly with status 0")
	}
}

func loadWGSupervisorInputs(p Paths) (*config.ClusterSpec, string, string, error) {
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return nil, "", "", fmt.Errorf("load cluster spec: %w", err)
	}
	privBytes, err := readCustodyFile(p.HostWGPrivateKey, 1024, true)
	if err != nil {
		return nil, "", "", fmt.Errorf("read host wg private key: %w", err)
	}
	hostPriv := strings.TrimSpace(string(privBytes))
	if err := ValidateWGKey(hostPriv); err != nil {
		return nil, "", "", fmt.Errorf("invalid host wg private key: %w", err)
	}
	pubBytes, err := readCustodyFile(p.GuestWGPublicKey, 1024, false)
	if err != nil {
		return nil, "", "", fmt.Errorf("read guest wg public key: %w", err)
	}
	guestPub := strings.TrimSpace(string(pubBytes))
	if err := ValidateWGKey(guestPub); err != nil {
		return nil, "", "", fmt.Errorf("invalid guest wg public key: %w", err)
	}
	return spec, hostPriv, guestPub, nil
}

func (s *WGSupervisor) waitPF(ctx context.Context, p Paths) error {
	timeout := s.PFReadyTimeout
	if timeout <= 0 {
		timeout = defaultWGPFReadyTimeout
	}
	pfCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return WaitPFReady(pfCtx, s.Runner, p.PFctlBin, PFReadyAny, s.pollInterval())
}

func prepareUtunFiles(p Paths) error {
	if err := os.MkdirAll(p.RunDir, 0o700); err != nil {
		return fmt.Errorf("create run dir %q: %w", p.RunDir, err)
	}
	for _, stale := range []string{p.WGUtunRaw, p.WGUtun} {
		if err := os.Remove(stale); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("unlink stale %q: %w", stale, err)
		}
	}
	return nil
}

func (s *WGSupervisor) startWireGuardGo(ctx context.Context, p Paths) (Process, error) {
	env := append(os.Environ(), "WG_TUN_NAME_FILE="+p.WGUtunRaw)
	proc, err := s.Starter.Start(ctx, CmdSpec{
		Name: p.WireGuardGoBin,
		Args: []string{"-f", "utun"},
		Env:  env,
	})
	if err != nil {
		return nil, fmt.Errorf("spawn wireguard-go: %w", err)
	}
	return proc, nil
}

func (s *WGSupervisor) configureAndPublish(
	ctx context.Context,
	p Paths,
	spec *config.ClusterSpec,
	hostPriv, guestPub string,
	waitCh <-chan error,
) (string, error) {
	utun, err := s.waitForUtunAndUAPI(ctx, p, waitCh)
	if err != nil {
		return "", err
	}
	vmIP := lookupLiveVMIP(ctx, p, s.Runner, spec.VM.MACAddress)
	wgConf, err := RenderHostWGConf(spec, hostPriv, guestPub, vmIP)
	if err != nil {
		return "", err
	}
	if _, err := s.Runner.Run(ctx, CmdSpec{
		Name:  p.WGBin,
		Args:  []string{"setconf", utun, "/dev/stdin"},
		Stdin: strings.NewReader(wgConf),
	}); err != nil {
		return "", fmt.Errorf("wg setconf %s: %w", utun, err)
	}
	if err := s.configureInterfaceAndRoutes(ctx, p, spec, utun); err != nil {
		return "", err
	}
	if err := s.verifyHostPeerConfigured(ctx, p, spec, utun, guestPub); err != nil {
		return "", err
	}
	if err := writeFileAtomic(p.WGUtun, []byte(utun+"\n"), 0o644); err != nil {
		return "", fmt.Errorf("publish wg.utun: %w", err)
	}
	_ = os.Remove(p.WGUtunRaw)
	return utun, nil
}

func (s *WGSupervisor) waitForUtunAndUAPI(ctx context.Context, p Paths, waitCh <-chan error) (string, error) {
	timeout := s.UAPITimeout
	if timeout <= 0 {
		timeout = defaultWGUAPITimeout
	}
	uapiCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var utun string
	interval := s.pollInterval()
	for {
		if utun == "" {
			if candidate, ok := readPublishedUtun(p.WGUtunRaw); ok {
				utun = candidate
			}
		}
		if utun != "" {
			if _, err := s.Runner.Run(uapiCtx, CmdSpec{Name: p.WGBin, Args: []string{"show", utun}}); err == nil {
				return utun, nil
			}
		}
		timer := time.NewTimer(interval)
		select {
		case exitErr := <-waitCh:
			timer.Stop()
			return "", fmt.Errorf("wireguard-go exited before UAPI ready: %w", exitErr)
		case <-uapiCtx.Done():
			timer.Stop()
			return "", fmt.Errorf("timed out waiting for wireguard-go utun/UAPI readiness: %w", uapiCtx.Err())
		case <-timer.C:
		}
	}
}

func (s *WGSupervisor) configureInterfaceAndRoutes(ctx context.Context, p Paths, spec *config.ClusterSpec, utun string) error {
	hostVPN, err := spec.HostVPNIP()
	if err != nil {
		return err
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return err
	}
	mtu := strconv.Itoa(spec.WireGuardMTU())
	if _, err := s.Runner.Run(ctx, CmdSpec{
		Name: p.IfconfigBin,
		Args: []string{utun, "inet", hostVPN.String() + "/32", hostVPN.String(), "mtu", mtu, "up"},
	}); err != nil {
		return fmt.Errorf("ifconfig %s up: %w", utun, err)
	}
	routes := []string{guestVPN.String() + "/32", spec.Network.VIPPoolCIDR}
	for _, dst := range routes {
		// Delete any stale kernel route before adding; missing-route errors are expected.
		_, _ = s.Runner.Run(ctx, CmdSpec{Name: p.RouteBin, Args: []string{"-n", "delete", "-inet", dst}})
		if _, err := s.Runner.Run(ctx, CmdSpec{
			Name: p.RouteBin,
			Args: []string{"-n", "add", "-inet", dst, "-interface", utun},
		}); err != nil {
			return fmt.Errorf("add route %s via %s: %w", dst, utun, err)
		}
	}
	return nil
}

func (s *WGSupervisor) verifyHostPeerConfigured(ctx context.Context, p Paths, spec *config.ClusterSpec, utun, guestPub string) error {
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return err
	}
	res, err := s.Runner.Run(ctx, CmdSpec{Name: p.WGBin, Args: []string{"show", utun, "dump"}})
	if err != nil {
		return fmt.Errorf("verify wg show %s dump: %w", utun, err)
	}
	dump, err := ParseWGDump(string(res.Stdout))
	if err != nil {
		return fmt.Errorf("parse wg show %s dump: %w", utun, err)
	}
	expected := map[string][]string{
		guestPub: {guestVPN.String() + "/32", spec.Network.VIPPoolCIDR},
	}
	return VerifyWGDump(dump, expected)
}

func (s *WGSupervisor) cleanupWG(p Paths, spec *config.ClusterSpec) {
	cleanupCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if guestVPN, err := spec.GuestVPNIP(); err == nil {
		_, _ = s.Runner.Run(cleanupCtx, CmdSpec{Name: p.RouteBin, Args: []string{"-n", "delete", "-inet", guestVPN.String() + "/32"}})
	}
	_, _ = s.Runner.Run(cleanupCtx, CmdSpec{Name: p.RouteBin, Args: []string{"-n", "delete", "-inet", spec.Network.VIPPoolCIDR}})
	_ = os.Remove(p.WGUtun)
	_ = os.Remove(p.WGUtunRaw)
}

func (s *WGSupervisor) pollInterval() time.Duration {
	if s.PollInterval > 0 {
		return s.PollInterval
	}
	return defaultWGPollInterval
}

func lookupLiveVMIP(ctx context.Context, p Paths, runner CmdRunner, mac string) netip.Addr {
	bridge, err := InspectBridge100(ctx, runner, p.IfconfigBin)
	if err != nil {
		return netip.Addr{}
	}
	data, err := readRegularFile(p.DHCPDLeases, maxSmallFileBytes)
	if err != nil {
		return netip.Addr{}
	}
	leases, err := ParseDHCPDLeases(bytes.NewReader(data))
	if err != nil {
		return netip.Addr{}
	}
	vmLease, found, err := ResolveVMLease(leases, mac, bridge.Subnet)
	if err != nil || !found {
		return netip.Addr{}
	}
	return vmLease.IP
}

func stopProcess(log *slog.Logger, proc Process, waitCh <-chan error) {
	// Skip signaling if the child has already exited and been reaped.
	select {
	case err, ok := <-waitCh:
		if ok && err != nil {
			log.Debug("wireguard-go already exited", "err", err)
		}
		return
	default:
	}
	if err := proc.Signal(syscall.SIGTERM); err != nil {
		log.Debug("wireguard-go SIGTERM skipped", "err", err)
	}
	timer := time.NewTimer(wgStopGracePeriod)
	defer timer.Stop()
	select {
	case err, ok := <-waitCh:
		if ok && err != nil {
			log.Debug("wireguard-go exited after SIGTERM", "err", err)
		}
	case <-timer.C:
		if err := proc.Kill(); err != nil {
			log.Debug("wireguard-go SIGKILL failed", "err", err)
		}
		if err, ok := <-waitCh; ok && err != nil {
			log.Debug("wireguard-go exited after SIGKILL", "err", err)
		}
	}
}
