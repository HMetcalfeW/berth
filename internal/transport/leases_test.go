package transport

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeBootpdMAC(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr string
	}{
		{name: "unpadded bootpd MAC", raw: "52:54:0:a:b:c", want: "52:54:00:0a:0b:0c"},
		{name: "already zero-padded", raw: "52:54:00:0a:0b:0c", want: "52:54:00:0a:0b:0c"},
		{name: "uppercase mixed", raw: "52:54:0:A:0B:f", want: "52:54:00:0a:0b:0f"},
		{name: "surrounding spaces", raw: " 52:54:0:1:2:3 ", want: "52:54:00:01:02:03"},
		{name: "too few octets", raw: "52:54:0:a:b", wantErr: "6 colon-separated"},
		{name: "empty octet", raw: "52:54::a:b:c", wantErr: "1-2 hex digits"},
		{name: "three-digit octet", raw: "52:54:000:a:b:c", wantErr: "1-2 hex digits"},
		{name: "invalid hex", raw: "52:54:0:g:b:c", wantErr: "invalid hex"},
		{name: "all zeros", raw: "0:0:0:0:0:0", wantErr: "all zeros"},
		{name: "multicast bit set", raw: "53:54:0:a:b:c", wantErr: "unicast"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeBootpdMAC(tc.raw)
			if tc.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tc.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseDHCPDLeases(t *testing.T) {
	t.Parallel()
	t.Run("valid multi-stanza with unpadded MAC and RFC4361 identifier", func(t *testing.T) {
		t.Parallel()
		input := `
# macOS bootpd leases
{
	name=other-vm
	ip_address=192.168.64.2
	hw_address=1,52:54:0:1:2:3
	identifier=ff,aa:bb:cc:dd:ee
	lease=0x67000001
}
{
	name=berth
	ip_address=192.168.64.9
	hw_address=1,52:54:0:a:b:c
	lease=0x6789abcd
}
{
	name=non-eth-ignored
	ip_address=192.168.64.10
	hw_address=6,52:54:0:a:b:d
	lease=0x6789abce
}
{
	name=ipv6-ignored
	ip_address=fe80::1
	hw_address=1,52:54:0:a:b:e
	lease=0x6789abcf
}
{
	name=incomplete-ignored
	ip_address=192.168.64.11
}
{
	name=malformed-mac-skipped
	ip_address=192.168.64.12
	hw_address=1,00:00:00:00:00:00
	lease=0x6789abd0
}
{
	name=malformed-multicast-skipped
	ip_address=192.168.64.13
	hw_address=1,53:54:0:a:b:c
	lease=0x6789abd1
}
{
	name=malformed-lease-skipped
	ip_address=192.168.64.14
	hw_address=1,52:54:0:1:2:4
	lease=0xNOTHEX
}
`
		leases, err := ParseDHCPDLeases(strings.NewReader(input))
		require.NoError(t, err)
		require.Len(t, leases, 2)
		assert.Equal(t, "52:54:00:01:02:03", leases[0].MAC)
		assert.Equal(t, netip.MustParseAddr("192.168.64.2"), leases[0].IP)
		assert.Equal(t, uint64(0x67000001), leases[0].LeaseTime)
		assert.Equal(t, "52:54:00:0a:0b:0c", leases[1].MAC)
		assert.Equal(t, netip.MustParseAddr("192.168.64.9"), leases[1].IP)
		assert.Equal(t, uint64(0x6789abcd), leases[1].LeaseTime)
	})

	t.Run("malformed inputs rejected", func(t *testing.T) {
		t.Parallel()
		badCases := []struct {
			name  string
			input string
		}{
			{name: "unclosed stanza", input: "{\nip_address=192.168.64.2\n"},
			{name: "unexpected close brace", input: "}\n"},
			{name: "nested open brace", input: "{\n{\n}\n"},
			{name: "content outside stanza", input: "ip_address=192.168.64.2\n"},
		}
		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				_, err := ParseDHCPDLeases(strings.NewReader(tc.input))
				require.Error(t, err)
			})
		}
	})
}

func TestResolveVMLease(t *testing.T) {
	t.Parallel()
	subnet := netip.MustParsePrefix("192.168.64.0/24")
	leases := []DHCPLease{
		{Name: "old-subnet", IP: netip.MustParseAddr("192.168.65.9"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x99999999},
		{Name: "older", IP: netip.MustParseAddr("192.168.64.4"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x67000010},
		{Name: "network-addr", IP: netip.MustParseAddr("192.168.64.0"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x99999999},
		{Name: "broadcast-addr", IP: netip.MustParseAddr("192.168.64.255"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x99999999},
		{Name: "newer-tie-1", IP: netip.MustParseAddr("192.168.64.7"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x6789abcd},
		{Name: "newer-tie-2", IP: netip.MustParseAddr("192.168.64.8"), MAC: "52:54:00:0a:0b:0c", LeaseTime: 0x6789abcd},
		{Name: "other-mac", IP: netip.MustParseAddr("192.168.64.20"), MAC: "52:54:00:11:22:33", LeaseTime: 0x99999999},
	}

	got, found, err := ResolveVMLease(leases, "52:54:0:a:b:c", subnet)
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, netip.MustParseAddr("192.168.64.8"), got.IP)

	// Unmatched MAC returns found=false without error.
	_, found, err = ResolveVMLease(leases, "52:54:00:aa:bb:cc", subnet)
	require.NoError(t, err)
	assert.False(t, found)

	// Invalid MAC or IPv6 prefix returns error.
	_, _, err = ResolveVMLease(leases, "bad-mac", subnet)
	require.Error(t, err)
	_, _, err = ResolveVMLease(leases, "52:54:00:0a:0b:0c", netip.MustParsePrefix("fd00::/64"))
	require.Error(t, err)
}

func TestParseBridgeIfconfigAndInspect(t *testing.T) {
	t.Parallel()
	info, err := ParseBridgeIfconfig(sampleBridge100Out)
	require.NoError(t, err)
	assert.Equal(t, netip.MustParseAddr("192.168.64.1"), info.Gateway)
	assert.Equal(t, netip.MustParsePrefix("192.168.64.0/24"), info.Subnet)

	// Non-contiguous netmask rejected.
	_, err = ParseBridgeIfconfig("bridge100:\n\tinet 192.168.64.1 netmask 0xff00ff00\n")
	require.Error(t, err)

	// Out-of-range prefix rejected.
	_, err = ParseBridgeIfconfig("bridge100:\n\tinet 192.168.64.1 netmask 0xffffffff\n")
	require.Error(t, err)

	// Missing inet returns ErrBridgeNotFound.
	_, err = ParseBridgeIfconfig("bridge100: flags=8863<UP>\n\tstatus: inactive\n")
	require.ErrorIs(t, err, ErrBridgeNotFound)

	// ParseInterfaceIPv4s extracts IPv4s cleanly.
	addrs := ParseInterfaceIPv4s(sampleEn0Out)
	assert.Equal(t, []netip.Addr{netip.MustParseAddr("192.0.2.50")}, addrs)

	// InspectBridge100 handles active, missing, and error cases.
	fr := &fakeRunner{
		handler: func(_ context.Context, call recordedCmd) (CmdResult, error) {
			assert.Equal(t, []string{BridgeInterface}, call.Args)
			return CmdResult{Stdout: []byte(sampleBridge100Out)}, nil
		},
	}
	got, err := InspectBridge100(context.Background(), fr, "")
	require.NoError(t, err)
	assert.Equal(t, info, got)

	missingRunner := &fakeRunner{
		handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
			return CmdResult{Stderr: []byte("ifconfig: interface bridge100 does not exist")}, errors.New("exit 1")
		},
	}
	_, err = InspectBridge100(context.Background(), missingRunner, DefaultIfconfigBin)
	require.ErrorIs(t, err, ErrBridgeNotFound)

	errRunner := &fakeRunner{
		handler: func(_ context.Context, _ recordedCmd) (CmdResult, error) {
			return CmdResult{Stderr: []byte("permission denied")}, errors.New("exit 1")
		},
	}
	_, err = InspectBridge100(context.Background(), errRunner, DefaultIfconfigBin)
	require.Error(t, err)
	assert.NotErrorIs(t, err, ErrBridgeNotFound)
}
