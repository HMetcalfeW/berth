package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"berth.io/berth/internal/config"
)

const defaultGuestCloseTimeout = 15 * time.Second

var (
	ociDigestPattern   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	ociTagPattern      = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)
	ociPathSegPattern  = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*$`)
	ociRegHostPattern  = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)
	disallowedOCIBytes = " \t\r\n*?;&|`$<>()[]{}\"'\\"
)

// Controller executes host operator workflows (spec sync, ingress open/close,
// host-only force closure, maintenance windows, and OCI image management)
// using root-owned state and hardened guest SSH.
type Controller struct {
	Paths             Paths
	Runner            CmdRunner
	Logger            *slog.Logger
	GuestCloseTimeout time.Duration
}

// NewController constructs a host transport Controller.
func NewController(paths Paths, runner CmdRunner, logger *slog.Logger) *Controller {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	return &Controller{
		Paths:             paths.withDefaults(),
		Runner:            runner,
		Logger:            defaultLogger(logger),
		GuestCloseTimeout: defaultGuestCloseTimeout,
	}
}

// SpecSync loads and validates ClusterSpec from specPath (including live
// bridge100 CIDR disjointness when bridge100 exists), atomically persists it
// to /var/db/berth/cluster-spec.json, reconciles host pf, and syncs guest wg0
// while keeping effective guest wg0 strictly .254-only when ingress.open is absent.
func (c *Controller) SpecSync(ctx context.Context, specPath string) error {
	log := defaultLogger(c.Logger).With("func", "Controller.SpecSync")
	p := c.Paths.withDefaults()
	spec, err := config.LoadFile(specPath)
	if err != nil {
		return fmt.Errorf("load source cluster spec: %w", err)
	}
	bridge, err := InspectBridge100(ctx, c.Runner, p.IfconfigBin)
	if err != nil && !errors.Is(err, ErrBridgeNotFound) {
		return fmt.Errorf("inspect bridge100 during spec sync: %w", err)
	}
	if err == nil {
		if err := spec.ValidateWithBridgeSubnet(bridge.Subnet); err != nil {
			return fmt.Errorf("live bridge100 disjointness: %w", err)
		}
	}
	canonical, err := spec.MarshalCanonicalJSON()
	if err != nil {
		return err
	}
	if err := writeFileAtomic(p.ClusterSpec, canonical, 0o600); err != nil {
		return fmt.Errorf("persist root cluster spec: %w", err)
	}
	state, _, err := collectHostPFState(ctx, p, c.Runner, spec)
	if err != nil {
		return err
	}
	if err := applyPFConfigAndAnchor(ctx, p, c.Runner, spec, state); err != nil {
		return err
	}
	if _, utunLive := readPublishedUtun(p.WGUtun); !utunLive {
		log.Info("spec persisted; guest wg0 sync skipped while wg.utun is absent")
		return nil
	}
	if err := c.syncGuestWG(ctx, p, spec, state.IngressOpen); err != nil {
		return fmt.Errorf("reconcile guest wg0 during spec sync: %w", err)
	}
	log.Info("cluster spec synchronized", "ingress_open", state.IngressOpen)
	return nil
}

// IngressOpen is a zero-argument operator command that reads ONLY root-owned
// /var/db/berth/cluster-spec.json, verifies IPv4 forwarding and live VM lease,
// syncs enrolled peers onto guest wg0 with dump read-back verification, creates
// /var/db/berth/ingress.open (0600), and reloads host pf. On marker write or pf
// reload failure after guest wg0 sync, it performs best-effort .254-only rollback.
func (c *Controller) IngressOpen(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.IngressOpen")
	p := c.Paths.withDefaults()
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return fmt.Errorf("load root cluster spec: %w", err)
	}
	if !queryIPForwarding(ctx, c.Runner, p.SysctlBin) {
		return errors.New("refusing to open ingress: net.inet.ip.forwarding is not enabled")
	}
	state, lease, err := collectHostPFState(ctx, p, c.Runner, spec)
	if err != nil {
		return err
	}
	if !lease.IsComplete() {
		return errors.New("refusing to open ingress: bridge100 or guest VM DHCP lease is not active")
	}
	if err := c.syncGuestWG(ctx, p, spec, true); err != nil {
		rbErr := c.rollbackIngressOpen(ctx, p, spec, state)
		return errors.Join(fmt.Errorf("sync guest wg0 peers for ingress open: %w", err), rbErr)
	}
	if err := writeFileAtomic(p.IngressOpen, []byte("open\n"), 0o600); err != nil {
		rbErr := c.rollbackIngressOpen(ctx, p, spec, state)
		return errors.Join(fmt.Errorf("write ingress.open marker: %w", err), rbErr)
	}
	state.IngressOpen = true
	state.IPForwarding = true
	if err := applyPFConfigAndAnchor(ctx, p, c.Runner, spec, state); err != nil {
		rbErr := c.rollbackIngressOpen(ctx, p, spec, state)
		return errors.Join(fmt.Errorf("reload pf for ingress open: %w", err), rbErr)
	}
	log.Info("external WireGuard ingress opened", "peers", len(spec.Network.Peers), "vm_ip", lease.VMIP.String())
	return nil
}

// ForceCloseHostPF executes host-only emergency ingress closure without
// contacting guest SSH (used by `berth destroy --force` and host-first close):
// removes ingress.open, reloads closed host pf, and kills all 4 external-peer
// pfctl -k host-pair state tuples.
func (c *Controller) ForceCloseHostPF(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.ForceCloseHostPF")
	p := c.Paths.withDefaults()
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return fmt.Errorf("load root cluster spec: %w", err)
	}
	if err := c.forceCloseHostPF(ctx, p, spec); err != nil {
		return err
	}
	log.Info("host-only pf ingress closed")
	return nil
}

// IngressClose is a zero-argument operator command that reads ONLY root-owned
// /var/db/berth/cluster-spec.json and fails closed host-first:
// (1) removes /var/db/berth/ingress.open, reloads closed host pf, and kills
// all 4 external-peer pfctl -k host-pair tuples, then (2) prunes guest wg0
// back to .254-only with wg show wg0 dump read-back under a bounded timeout.
func (c *Controller) IngressClose(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.IngressClose")
	p := c.Paths.withDefaults()
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return fmt.Errorf("load root cluster spec: %w", err)
	}

	var errs []error
	if err := c.forceCloseHostPF(ctx, p, spec); err != nil {
		errs = append(errs, err)
	}
	guestTimeout := c.GuestCloseTimeout
	if guestTimeout <= 0 {
		guestTimeout = defaultGuestCloseTimeout
	}
	guestCtx, cancel := context.WithTimeout(ctx, guestTimeout)
	defer cancel()
	if err := c.syncGuestWG(guestCtx, p, spec, false); err != nil {
		errs = append(errs, fmt.Errorf("prune guest wg0 to operator-only: %w", err))
	}
	if err := errors.Join(errs...); err != nil {
		return err
	}
	log.Info("external WireGuard ingress closed")
	return nil
}

func (c *Controller) forceCloseHostPF(ctx context.Context, p Paths, spec *config.ClusterSpec) error {
	var errs []error
	if err := os.Remove(p.IngressOpen); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("remove ingress.open marker: %w", err))
	}
	state, lease, stateErr := collectHostPFState(ctx, p, c.Runner, spec)
	if stateErr != nil {
		errs = append(errs, fmt.Errorf("collect host pf state: %w", stateErr))
		// Fail closed with pre-lease anchor so kernel pf never stays open on lease parse errors.
		fallback := PFAnchorState{IngressOpen: false, ExternalIface: p.ExternalIface}
		if err := applyPFConfigAndAnchor(ctx, p, c.Runner, spec, fallback); err != nil {
			errs = append(errs, fmt.Errorf("reload fallback pre-lease pf anchor: %w", err))
		}
	} else {
		state.IngressOpen = false
		if err := applyPFConfigAndAnchor(ctx, p, c.Runner, spec, state); err != nil {
			errs = append(errs, fmt.Errorf("reload closed pf anchor: %w", err))
		}
	}
	if killErr := c.killExternalStates(ctx, p, spec, lease); killErr != nil {
		errs = append(errs, killErr)
	}
	return errors.Join(errs...)
}

func (c *Controller) rollbackIngressOpen(ctx context.Context, p Paths, spec *config.ClusterSpec, state PFAnchorState) error {
	var errs []error
	if err := os.Remove(p.IngressOpen); err != nil && !errors.Is(err, os.ErrNotExist) {
		errs = append(errs, fmt.Errorf("rollback remove ingress.open: %w", err))
	}
	timeout := c.GuestCloseTimeout
	if timeout <= 0 {
		timeout = defaultGuestCloseTimeout
	}
	rbCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	state.IngressOpen = false
	if err := applyPFConfigAndAnchor(rbCtx, p, c.Runner, spec, state); err != nil {
		errs = append(errs, fmt.Errorf("rollback closed pf anchor: %w", err))
	}
	if err := c.syncGuestWG(rbCtx, p, spec, false); err != nil {
		errs = append(errs, fmt.Errorf("rollback guest wg0 to operator-only: %w", err))
	}
	return errors.Join(errs...)
}

// MaintOpen validates mode ("pull" or "apt") and ttlSeconds (default 1800,
// strictly capped to 1..1800) and invokes guest /usr/local/libexec/berth-maint
// open over hardened SSH.
func (c *Controller) MaintOpen(ctx context.Context, mode string, ttlSeconds int) error {
	log := defaultLogger(c.Logger).With("func", "Controller.MaintOpen")
	if mode != MaintModePull && mode != MaintModeApt {
		return fmt.Errorf("maintenance mode %q must be %q or %q", mode, MaintModePull, MaintModeApt)
	}
	if ttlSeconds == 0 {
		ttlSeconds = MaxMaintTTLSeconds
	}
	if ttlSeconds < MinMaintTTLSeconds || ttlSeconds > MaxMaintTTLSeconds {
		return fmt.Errorf("maintenance ttl %d must be between %d and %d seconds", ttlSeconds, MinMaintTTLSeconds, MaxMaintTTLSeconds)
	}
	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	var stdin io.Reader
	if ttlSeconds != MaxMaintTTLSeconds {
		stdin = strings.NewReader(strconv.Itoa(ttlSeconds) + "\n")
	}
	if _, err := sshClient.Run(ctx, stdin, "sudo", "-n", "/usr/local/libexec/berth-maint", "open", "--mode", mode); err != nil {
		return fmt.Errorf("open guest maintenance (%s): %w", mode, err)
	}
	log.Info("guest maintenance window opened", "mode", mode, "ttl_seconds", ttlSeconds)
	return nil
}

// MaintClose closes the guest maintenance window immediately via hardened SSH.
func (c *Controller) MaintClose(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.MaintClose")
	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	if _, err := sshClient.Run(ctx, nil, "sudo", "-n", "/usr/local/libexec/berth-maint", "close"); err != nil {
		return fmt.Errorf("close guest maintenance: %w", err)
	}
	log.Info("guest maintenance window closed")
	return nil
}

// ImageImport validates tarballPath (regular non-symlink) and tag, then streams
// the OCI tarball over pinned guest SSH into /usr/local/libexec/berth-image-import.
func (c *Controller) ImageImport(ctx context.Context, tarballPath, tag string) error {
	log := defaultLogger(c.Logger).With("func", "Controller.ImageImport")
	if tarballPath == "" {
		return errors.New("tarball path must not be empty")
	}
	normTag, err := ValidateOCITagRef(tag)
	if err != nil {
		return fmt.Errorf("invalid image tag: %w", err)
	}
	f, err := openRegularNoFollow(tarballPath)
	if err != nil {
		return fmt.Errorf("open image tarball %q: %w", tarballPath, err)
	}
	defer func() { _ = f.Close() }()

	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	if _, err := sshClient.Run(ctx, f, "sudo", "-n", "/usr/local/libexec/berth-image-import", "import", normTag); err != nil {
		return fmt.Errorf("import guest image %s: %w", normTag, err)
	}
	log.Info("guest OCI image imported", "tag", normTag)
	return nil
}

// ImagePrePull validates a digest-pinned OCI reference and invokes guest
// `/usr/local/libexec/berth-image-import pre-pull` over hardened SSH.
func (c *Controller) ImagePrePull(ctx context.Context, digestRef string) error {
	log := defaultLogger(c.Logger).With("func", "Controller.ImagePrePull")
	normRef, err := ValidateOCIDigestRef(digestRef)
	if err != nil {
		return fmt.Errorf("invalid digest-pinned image ref: %w", err)
	}
	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	if _, err := sshClient.Run(ctx, nil, "sudo", "-n", "/usr/local/libexec/berth-image-import", "pre-pull", normRef); err != nil {
		return fmt.Errorf("pre-pull guest image %s: %w", normRef, err)
	}
	log.Info("guest OCI image pre-pulled", "ref", normRef)
	return nil
}

// ImageRetag validates tag and digest, then invokes guest
// `/usr/local/libexec/berth-image-import retag` over hardened SSH.
func (c *Controller) ImageRetag(ctx context.Context, tag, digest string) error {
	log := defaultLogger(c.Logger).With("func", "Controller.ImageRetag")
	normTag, err := ValidateOCITagRef(tag)
	if err != nil {
		return fmt.Errorf("invalid retag target: %w", err)
	}
	normDigest, err := ValidateOCIDigest(digest)
	if err != nil {
		return fmt.Errorf("invalid retag digest: %w", err)
	}
	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	if _, err := sshClient.Run(ctx, nil, "sudo", "-n", "/usr/local/libexec/berth-image-import", "retag", normTag, "@"+normDigest); err != nil {
		return fmt.Errorf("retag guest image %s -> %s: %w", normTag, normDigest, err)
	}
	log.Info("guest OCI image retagged", "tag", normTag, "digest", normDigest)
	return nil
}

// ImageReclaim invokes guest `/usr/local/libexec/berth-image-import reclaim`
// over hardened SSH to unpin and remove N-2 and older image sibling refs.
func (c *Controller) ImageReclaim(ctx context.Context) error {
	log := defaultLogger(c.Logger).With("func", "Controller.ImageReclaim")
	sshClient, err := c.guestSSHClient()
	if err != nil {
		return err
	}
	if _, err := sshClient.Run(ctx, nil, "sudo", "-n", "/usr/local/libexec/berth-image-import", "reclaim"); err != nil {
		return fmt.Errorf("reclaim guest images: %w", err)
	}
	log.Info("guest OCI image reclamation complete")
	return nil
}

// ValidateOCIDigest verifies that raw is a lowercase sha256 digest (accepting an
// optional leading '@') and returns canonical "sha256:<64-hex>".
func ValidateOCIDigest(raw string) (string, error) {
	if raw == "" || strings.ContainsAny(raw, disallowedOCIBytes) {
		return "", fmt.Errorf("digest %q contains empty or disallowed characters", raw)
	}
	clean := strings.TrimPrefix(raw, "@")
	if !ociDigestPattern.MatchString(clean) {
		return "", fmt.Errorf("digest %q must match sha256:<64 lowercase hex>", raw)
	}
	return clean, nil
}

// ValidateOCITagRef validates an OCI tagged image reference, rejects shell
// metacharacters and digest suffixes, and returns its Docker/OCI normalized form.
func ValidateOCITagRef(raw string) (string, error) {
	if err := checkRawOCISyntax(raw); err != nil {
		return "", err
	}
	if strings.Contains(raw, "@") {
		return "", fmt.Errorf("tagged OCI reference %q must not contain '@'", raw)
	}
	lastColon := strings.LastIndex(raw, ":")
	lastSlash := strings.LastIndex(raw, "/")
	if lastColon <= lastSlash {
		return "", fmt.Errorf("tagged OCI reference %q must include an explicit :tag", raw)
	}
	repoPart := raw[:lastColon]
	tagPart := raw[lastColon+1:]
	if !ociTagPattern.MatchString(tagPart) {
		return "", fmt.Errorf("OCI tag %q is invalid", tagPart)
	}
	normRepo, err := normalizeOCIRepo(repoPart)
	if err != nil {
		return "", err
	}
	return normRepo + ":" + tagPart, nil
}

// ValidateOCIDigestRef validates an immutable @sha256-pinned OCI reference,
// rejects shell metacharacters, and returns canonical "<normRepo>@sha256:<hex>".
func ValidateOCIDigestRef(raw string) (string, error) {
	if err := checkRawOCISyntax(raw); err != nil {
		return "", err
	}
	repoAndTag, digestPart, ok := strings.Cut(raw, "@")
	if !ok || strings.Contains(digestPart, "@") {
		return "", fmt.Errorf("digest-pinned OCI reference %q must contain exactly one '@'", raw)
	}
	normDigest, err := ValidateOCIDigest(digestPart)
	if err != nil {
		return "", err
	}
	repoPart := repoAndTag
	lastColon := strings.LastIndex(repoAndTag, ":")
	lastSlash := strings.LastIndex(repoAndTag, "/")
	if lastColon > lastSlash {
		tagPart := repoAndTag[lastColon+1:]
		if !ociTagPattern.MatchString(tagPart) {
			return "", fmt.Errorf("OCI tag %q in digest reference is invalid", tagPart)
		}
		repoPart = repoAndTag[:lastColon]
	}
	normRepo, err := normalizeOCIRepo(repoPart)
	if err != nil {
		return "", err
	}
	return normRepo + "@" + normDigest, nil
}

func checkRawOCISyntax(raw string) error {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return errors.New("OCI reference must be non-empty without surrounding whitespace")
	}
	if strings.ContainsAny(raw, disallowedOCIBytes) {
		return fmt.Errorf("OCI reference %q contains disallowed characters", raw)
	}
	if strings.Contains(raw, "..") || strings.HasPrefix(raw, "/") || strings.HasSuffix(raw, "/") {
		return fmt.Errorf("OCI reference %q contains invalid path traversal or slashes", raw)
	}
	return nil
}

func normalizeOCIRepo(repo string) (string, error) {
	if repo == "" || strings.Contains(repo, "//") {
		return "", fmt.Errorf("OCI repository %q is invalid", repo)
	}
	parts := strings.Split(repo, "/")
	if len(parts) == 1 {
		if !ociPathSegPattern.MatchString(parts[0]) {
			return "", fmt.Errorf("OCI repository segment %q is invalid", parts[0])
		}
		return "docker.io/library/" + parts[0], nil
	}
	first := parts[0]
	hasDomain := first == "localhost" || strings.ContainsAny(first, ".:")
	startIdx := 0
	if hasDomain {
		if err := validateOCIRegistryHost(first); err != nil {
			return "", err
		}
		startIdx = 1
	}
	for _, seg := range parts[startIdx:] {
		if !ociPathSegPattern.MatchString(seg) {
			return "", fmt.Errorf("OCI repository segment %q is invalid", seg)
		}
	}
	if hasDomain {
		return repo, nil
	}
	return "docker.io/" + repo, nil
}

func validateOCIRegistryHost(hostPort string) error {
	host, portStr, hasPort := strings.Cut(hostPort, ":")
	if !ociRegHostPattern.MatchString(host) {
		return fmt.Errorf("OCI registry host %q is invalid", host)
	}
	if hasPort {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return fmt.Errorf("OCI registry port %q is invalid", portStr)
		}
	}
	return nil
}

func (c *Controller) guestSSHClient() (*SSHClient, error) {
	p := c.Paths.withDefaults()
	spec, err := config.LoadPersisted(p.ClusterSpec)
	if err != nil {
		return nil, fmt.Errorf("load root cluster spec: %w", err)
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return nil, err
	}
	return NewSSHClient(p, guestVPN, c.Runner)
}

func (c *Controller) syncGuestWG(ctx context.Context, p Paths, spec *config.ClusterSpec, ingressOpen bool) error {
	hostPub, err := c.resolveHostWGPublicKey(ctx, p)
	if err != nil {
		return err
	}
	payload, err := RenderGuestPeerReplacePayload(spec, hostPub, ingressOpen)
	if err != nil {
		return err
	}
	expected, err := ExpectedWGPeers(spec, hostPub, ingressOpen)
	if err != nil {
		return err
	}
	guestVPN, err := spec.GuestVPNIP()
	if err != nil {
		return err
	}
	sshClient, err := NewSSHClient(p, guestVPN, c.Runner)
	if err != nil {
		return err
	}
	res, err := sshClient.Run(ctx, strings.NewReader(payload), "sudo", "-n", "/usr/local/libexec/berth-maint", "wg-peer-replace")
	if err != nil {
		return fmt.Errorf("guest wg-peer-replace failed: %w", err)
	}
	dump, err := ParseWGDump(string(res.Stdout))
	if err != nil {
		return fmt.Errorf("parse guest wg0 dump read-back: %w", err)
	}
	if err := VerifyWGDump(dump, expected); err != nil {
		return fmt.Errorf("verify guest wg0 dump read-back: %w", err)
	}
	return nil
}

func (c *Controller) resolveHostWGPublicKey(ctx context.Context, p Paths) (string, error) {
	if pubData, err := readCustodyFile(p.HostWGPublicKey, 1024, false); err == nil {
		pub := strings.TrimSpace(string(pubData))
		if err := ValidateWGKey(pub); err != nil {
			return "", fmt.Errorf("invalid host wg public key: %w", err)
		}
		return pub, nil
	}
	privData, err := readCustodyFile(p.HostWGPrivateKey, 1024, true)
	if err != nil {
		return "", fmt.Errorf("read host wg key for public key derivation: %w", err)
	}
	priv := strings.TrimSpace(string(privData))
	if err := ValidateWGKey(priv); err != nil {
		return "", fmt.Errorf("invalid host wg private key: %w", err)
	}
	res, err := c.Runner.Run(ctx, CmdSpec{
		Name:  p.WGBin,
		Args:  []string{"pubkey"},
		Stdin: strings.NewReader(priv + "\n"),
	})
	if err != nil {
		return "", fmt.Errorf("derive host wg public key: %w", err)
	}
	pub := strings.TrimSpace(string(res.Stdout))
	if err := ValidateWGKey(pub); err != nil {
		return "", fmt.Errorf("derived host wg public key invalid: %w", err)
	}
	return pub, nil
}

func (c *Controller) killExternalStates(ctx context.Context, p Paths, spec *config.ClusterSpec, lease LeaseTuple) error {
	log := defaultLogger(c.Logger).With("func", "Controller.killExternalStates")
	extIface := p.ExternalIface
	if extIface == "" {
		extIface = ExternalInterface
	}
	var en0IPs []netip.Addr
	res, err := c.Runner.Run(ctx, CmdSpec{Name: p.IfconfigBin, Args: []string{extIface}})
	if err != nil {
		log.Warn("external interface unavailable during state kill; killing VM-pair states only", "iface", extIface, "err", err)
	} else {
		en0IPs = ParseInterfaceIPv4s(string(res.Stdout))
		if len(en0IPs) == 0 {
			log.Warn("no IPv4 address on external interface during state kill; killing VM-pair states only", "iface", extIface)
		}
	}
	var selfIPs []netip.Addr
	if lease.VMNetGateway.IsValid() {
		selfIPs = append(selfIPs, lease.VMNetGateway)
	}
	if hostVPN, err := spec.HostVPNIP(); err == nil {
		selfIPs = append(selfIPs, hostVPN)
	}
	_, err = KillPFStates(ctx, c.Runner, p.PFctlBin, lease.BridgeSubnet, lease.VMIP, en0IPs, selfIPs)
	if err != nil {
		return fmt.Errorf("kill external pf states: %w", err)
	}
	return nil
}

func openRegularNoFollow(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if fd < 0 {
		return nil, errors.New("invalid file descriptor")
	}
	f := os.NewFile(uintptr(fd), path)
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("must be a regular file")
	}
	return f, nil
}
