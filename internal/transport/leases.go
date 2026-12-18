package transport

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
)

// ErrBridgeNotFound indicates that the macOS vmnet bridge100 interface is not
// currently present (normal before vfkit boots).
var ErrBridgeNotFound = errors.New("bridge100 interface not found")

// DHCPLease represents a single parsed IPv4 Ethernet stanza from macOS /var/db/dhcpd_leases.
type DHCPLease struct {
	Name      string
	IP        netip.Addr
	MAC       string
	LeaseTime uint64
}

// BridgeInfo describes the active IPv4 address and subnet of macOS bridge100.
type BridgeInfo struct {
	Gateway netip.Addr
	Subnet  netip.Prefix
}

// NormalizeBootpdMAC parses a MAC address formatted by macOS bootpd (which omits
// leading zeros on octets < 0x10, e.g. "52:54:0:a:b:c") and returns its
// canonical lowercase zero-padded "%02x" representation.
func NormalizeBootpdMAC(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	parts := strings.Split(trimmed, ":")
	if len(parts) != 6 {
		return "", fmt.Errorf("MAC address %q must have 6 colon-separated octets", raw)
	}
	var octets [6]byte
	var allZero byte
	for i, part := range parts {
		if len(part) < 1 || len(part) > 2 {
			return "", fmt.Errorf("MAC address %q octet %d must have 1-2 hex digits", raw, i)
		}
		v, err := strconv.ParseUint(part, 16, 8)
		if err != nil {
			return "", fmt.Errorf("MAC address %q octet %d is invalid hex: %w", raw, i, err)
		}
		octets[i] = byte(v)
		allZero |= octets[i]
	}
	if allZero == 0 {
		return "", fmt.Errorf("MAC address %q must not be all zeros", raw)
	}
	if octets[0]&0x01 != 0 {
		return "", fmt.Errorf("MAC address %q must be unicast", raw)
	}
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x",
		octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]), nil
}

// ParseDHCPDLeases parses macOS /var/db/dhcpd_leases stanzas, normalizing unpadded
// bootpd MAC octets to zero-padded lowercase "%02x" form.
func ParseDHCPDLeases(r io.Reader) ([]DHCPLease, error) {
	scanner := bufio.NewScanner(r)
	var leases []DHCPLease
	inStanza := false
	var cur stanzaFields
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "{" {
			if inStanza {
				return nil, fmt.Errorf("dhcpd_leases line %d: unexpected nested '{'", lineNum)
			}
			inStanza = true
			cur = stanzaFields{}
			continue
		}
		if line == "}" {
			if !inStanza {
				return nil, fmt.Errorf("dhcpd_leases line %d: unexpected '}'", lineNum)
			}
			inStanza = false
			if lease, ok := cur.toLease(); ok {
				leases = append(leases, lease)
			}
			continue
		}
		if !inStanza {
			return nil, fmt.Errorf("dhcpd_leases line %d: content outside stanza", lineNum)
		}
		cur.applyLine(line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan dhcpd_leases: %w", err)
	}
	if inStanza {
		return nil, errors.New("dhcpd_leases: unclosed stanza at EOF")
	}
	return leases, nil
}

type stanzaFields struct {
	name      string
	ipAddress string
	hwAddress string
	leaseRaw  string
}

func (s *stanzaFields) applyLine(line string) {
	key, val, ok := strings.Cut(line, "=")
	if !ok {
		return
	}
	key = strings.TrimSpace(key)
	val = strings.TrimSpace(val)
	switch key {
	case "name":
		s.name = val
	case "ip_address":
		s.ipAddress = val
	case "hw_address":
		s.hwAddress = val
	case "lease":
		s.leaseRaw = val
	}
}

func (s stanzaFields) toLease() (DHCPLease, bool) {
	if s.ipAddress == "" || s.hwAddress == "" {
		return DHCPLease{}, false
	}
	// macOS bootpd encodes Ethernet hardware addresses as "1,<mac>".
	hwType, rawMAC, ok := strings.Cut(s.hwAddress, ",")
	if !ok || strings.TrimSpace(hwType) != "1" {
		return DHCPLease{}, false
	}
	addr, err := netip.ParseAddr(s.ipAddress)
	if err != nil || !addr.Is4() {
		return DHCPLease{}, false
	}
	mac, err := NormalizeBootpdMAC(rawMAC)
	if err != nil {
		// Skip malformed stanzas (e.g. zero/multicast MAC) rather than aborting all leases.
		return DHCPLease{}, false
	}
	var leaseTime uint64
	if s.leaseRaw != "" {
		leaseTime, err = strconv.ParseUint(s.leaseRaw, 0, 64)
		if err != nil {
			return DHCPLease{}, false
		}
	}
	return DHCPLease{
		Name:      s.name,
		IP:        addr,
		MAC:       mac,
		LeaseTime: leaseTime,
	}, true
}

// ResolveVMLease selects the newest lease matching mac whose IPv4 address lies
// strictly within the usable host range of bridgeSubnet.
func ResolveVMLease(leases []DHCPLease, mac string, bridgeSubnet netip.Prefix) (DHCPLease, bool, error) {
	canonicalMAC, err := NormalizeBootpdMAC(mac)
	if err != nil {
		return DHCPLease{}, false, fmt.Errorf("resolve VM lease mac: %w", err)
	}
	if !bridgeSubnet.IsValid() || !bridgeSubnet.Addr().Is4() {
		return DHCPLease{}, false, fmt.Errorf("invalid bridge100 IPv4 prefix %q", bridgeSubnet)
	}
	masked := bridgeSubnet.Masked()
	netAddr := masked.Addr()
	bcastAddr := broadcastIPv4(masked)

	var best DHCPLease
	found := false
	for _, l := range leases {
		if l.MAC != canonicalMAC {
			continue
		}
		if !masked.Contains(l.IP) || l.IP == netAddr || l.IP == bcastAddr {
			continue
		}
		// Prefer higher lease timestamp; on ties prefer the later entry appended by bootpd.
		if !found || l.LeaseTime >= best.LeaseTime {
			best = l
			found = true
		}
	}
	return best, found, nil
}

// ParseBridgeIfconfig extracts the primary IPv4 gateway address and subnet CIDR
// from Darwin `ifconfig bridge100` output.
func ParseBridgeIfconfig(output string) (BridgeInfo, error) {
	for _, rawLine := range strings.Split(output, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 4 || fields[0] != "inet" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || !addr.Is4() {
			continue
		}
		maskStr := findFieldValue(fields[2:], "netmask")
		if maskStr == "" {
			continue
		}
		prefixLen, err := parseHexNetmaskBits(maskStr)
		if err != nil {
			return BridgeInfo{}, fmt.Errorf("parse bridge100 netmask %q: %w", maskStr, err)
		}
		if prefixLen < 8 || prefixLen > 30 {
			return BridgeInfo{}, fmt.Errorf("bridge100 prefix length /%d outside supported /8../30 range", prefixLen)
		}
		subnet := netip.PrefixFrom(addr, prefixLen).Masked()
		return BridgeInfo{Gateway: addr, Subnet: subnet}, nil
	}
	return BridgeInfo{}, ErrBridgeNotFound
}

// ParseInterfaceIPv4s extracts all IPv4 addresses assigned to an interface from
// Darwin `ifconfig <iface>` output.
func ParseInterfaceIPv4s(output string) []netip.Addr {
	var addrs []netip.Addr
	for _, rawLine := range strings.Split(output, "\n") {
		fields := strings.Fields(rawLine)
		if len(fields) < 2 || fields[0] != "inet" {
			continue
		}
		addr, err := netip.ParseAddr(fields[1])
		if err != nil || !addr.Is4() {
			continue
		}
		addrs = append(addrs, addr)
	}
	return addrs
}

// InspectBridge100 queries Darwin `ifconfig bridge100` via runner and returns
// ErrBridgeNotFound when bridge100 has not yet been created by vmnet.
func InspectBridge100(ctx context.Context, runner CmdRunner, ifconfigBin string) (BridgeInfo, error) {
	if runner == nil {
		runner = OSCmdRunner{}
	}
	if ifconfigBin == "" {
		ifconfigBin = DefaultIfconfigBin
	}
	res, err := runner.Run(ctx, CmdSpec{
		Name: ifconfigBin,
		Args: []string{BridgeInterface},
	})
	if err != nil {
		stderrLower := strings.ToLower(string(res.Stderr))
		if strings.Contains(stderrLower, "does not exist") || strings.Contains(stderrLower, "no such interface") {
			return BridgeInfo{}, ErrBridgeNotFound
		}
		return BridgeInfo{}, fmt.Errorf("inspect %s: %w", BridgeInterface, err)
	}
	return ParseBridgeIfconfig(string(res.Stdout))
}

func findFieldValue(fields []string, key string) string {
	for i := 0; i+1 < len(fields); i++ {
		if fields[i] == key {
			return fields[i+1]
		}
	}
	return ""
}

func parseHexNetmaskBits(raw string) (int, error) {
	v, err := strconv.ParseUint(raw, 0, 32)
	if err != nil {
		return 0, err
	}
	mask := uint32(v)
	inv := ^mask
	if inv&(inv+1) != 0 {
		return 0, fmt.Errorf("non-contiguous netmask %s", raw)
	}
	return bits.OnesCount32(mask), nil
}

func broadcastIPv4(prefix netip.Prefix) netip.Addr {
	masked := prefix.Masked()
	base := masked.Addr().As4()
	hostMask := uint32(0xffffffff) >> uint(masked.Bits())
	val := binary.BigEndian.Uint32(base[:]) | hostMask
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], val)
	return netip.AddrFrom4(out)
}
