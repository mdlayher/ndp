package ndp

// Package ndp_test not used because we need access to direct option marshaling
// and unmarshaling functions.

import (
	"bytes"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/mdlayher/ndp/internal/ndptest"
)

// An optionSub is a sub-test structure for Option marshal/unmarshal tests.
type optionSub struct {
	name string
	os   []Option
	bs   [][]byte
	ok   bool
}

func TestOptionMarshalUnmarshal(t *testing.T) {
	tests := []struct {
		name string
		subs []optionSub
	}{
		{
			name: "raw option",
			subs: roTests(),
		},
		{
			name: "link layer address",
			subs: llaTests(),
		},
		{
			name: "MTU",
			subs: []optionSub{{
				name: "ok",
				os:   []Option{NewMTU(1500)},
				bs: [][]byte{
					{0x05, 0x01, 0x00, 0x00},
					{0x00, 0x00, 0x05, 0xdc},
				},
				ok: true,
			}},
		},
		{
			name: "prefix information",
			subs: piTests(),
		},
		{
			name: "route information",
			subs: riTests(),
		},
		{
			name: "recursive DNS servers",
			subs: rdnssTests(),
		},
		{
			name: "RA flags extension",
			subs: raFlagsExtensionTests(),
		},
		{
			name: "DNS search list",
			subs: dnsslTests(),
		},
		{
			name: "captive portal",
			subs: cpTests(),
		},
		{
			name: "pref64",
			subs: pref64Tests(),
		},
		{
			name: "nonce",
			subs: nonceTests(),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, st := range tt.subs {
				t.Run(st.name, func(t *testing.T) {
					b, err := marshalOptions(st.os)

					if err != nil && st.ok {
						t.Fatalf("unexpected error: %v", err)
					}
					if err == nil && !st.ok {
						t.Fatal("expected an error, but none occurred")
					}
					if err != nil {
						t.Logf("OK error: %v", err)
						return
					}

					ttb := ndptest.Merge(st.bs)
					if diff := cmp.Diff(ttb, b); diff != "" {
						t.Fatalf("unexpected options bytes (-want +got):\n%s", diff)
					}

					got, err := parseOptions(b)
					if err != nil {
						t.Fatalf("failed to unmarshal options: %v", err)
					}

					if diff := cmp.Diff(st.os, got, cmp.Comparer(addrEqual), cmp.Comparer(prefixEqual)); diff != "" {
						t.Fatalf("unexpected options (-want +got):\n%s", diff)
					}
				})
			}
		})
	}
}

func TestOptionUnmarshalError(t *testing.T) {
	type sub struct {
		name string
		bs   [][]byte
	}

	tests := []struct {
		name string
		o    Option
		subs []sub
	}{
		{
			name: "raw option",
			o:    &RawOption{},
			subs: []sub{
				{
					name: "short",
					bs:   [][]byte{{0x01}},
				},
				{
					name: "misleading length",
					bs:   [][]byte{{0x10, 0x10}},
				},
				{
					name: "long, truncated",
					bs: [][]byte{
						{0x0a, 32},
						ndptest.Zero(253),
					},
				},
			},
		},
		{
			name: "link layer address",
			o:    &LinkLayerAddress{},
			subs: []sub{
				{
					name: "short",
					bs:   [][]byte{{0x01, 0x01, 0xff}},
				},
				{
					name: "invalid direction",
					bs: [][]byte{
						{0x10, 0x01},
						ndptest.MAC,
					},
				},
				{
					name: "long",
					bs: [][]byte{
						{0x01, 0x02},
						ndptest.Zero(16),
					},
				},
			},
		},
		{
			name: "mtu",
			o:    new(MTU),
			subs: []sub{
				{
					name: "short",
					bs:   [][]byte{{0x01}},
				},
			},
		},
		{
			name: "prefix information",
			o:    &PrefixInformation{},
			subs: []sub{
				{
					name: "short",
					bs:   [][]byte{{0x01}},
				},
			},
		},
		{
			name: "route information",
			o:    &RouteInformation{},
			subs: []sub{
				{
					name: "short",
					bs:   [][]byte{{0x01}},
				},

				{
					name: "bad /0",
					bs: [][]byte{
						// Length must be 1-3.
						{24, 0x04},
						ndptest.Zero(30),
					},
				},
				{
					name: "bad /64",
					bs: [][]byte{
						// Length must be 2-3.
						{24, 0x01},
						{64, 0x04},
						{0x00, 0x00, 0x00, 0xff},
					},
				},
				{
					name: "bad /96",
					bs: [][]byte{
						// Length must be 3.
						{24, 0x04},
						{96, 0x04},
						ndptest.Zero(28),
					},
				},
				{
					name: "bad /255",
					bs: [][]byte{
						{24, 0x01},
						// Invalid IPv6 prefix.
						{0xff, 0x00},
						ndptest.Zero(4),
					},
				},
				{
					name: "bad preference",
					bs: [][]byte{
						{24, 0x01},
						// Reserved preference.
						{0, 0x10},
						ndptest.Zero(4),
					},
				},
			},
		},
		{
			name: "rdnss",
			o:    &RecursiveDNSServer{},
			subs: []sub{
				{
					name: "no servers",
					bs: [][]byte{
						{25, 1},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// No servers.
					},
				},
				{
					name: "bad first server",
					bs: [][]byte{
						{25, 2},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// First server, half an IPv6 address.
						ndptest.Zero(8),
					},
				},
				{
					name: "bad second server",
					bs: [][]byte{
						{25, 4},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// First server.
						ndptest.Zero(16),
						// Second server, half an IPv6 address.
						ndptest.Zero(8),
					},
				},
			},
		},
		{
			name: "ra flags extension",
			o:    &RAFlagsExtension{},
			subs: []sub{
				{
					name: "short flags",
					bs: [][]byte{
						{26, 1},
						// Short flags.
						ndptest.Zero(5),
					},
				},
			},
		},
		{
			name: "dnssl",
			o:    &DNSSearchList{},
			subs: []sub{
				{
					name: "no domains",
					bs: [][]byte{
						{31, 1},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// No domains.
					},
				},
				{
					name: "misleading length",
					bs: [][]byte{
						{31, 2},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// Length misleading.
						{0xff},
						ndptest.Zero(7),
					},
				},
				{
					name: "no room for null terminator",
					bs: [][]byte{
						{31, 2},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// Length leaves no room for null terminator.
						{7},
						ndptest.Zero(7),
					},
				},
				{
					name: "no domains, padded",
					bs: [][]byte{
						{31, 2},
						// Reserved.
						{0x00, 0x00},
						// Lifetime.
						ndptest.Zero(4),
						// No domains.
						ndptest.Zero(8),
					},
				},
			},
		},
		{
			name: "captive portal",
			o:    new(CaptivePortal),
			subs: []sub{
				{
					name: "null URI",
					bs: [][]byte{
						{37, 1},
						// URI.
						ndptest.Zero(6),
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for _, st := range tt.subs {
				t.Run(st.name, func(t *testing.T) {
					err := tt.o.unmarshal(ndptest.Merge(st.bs))

					if err == nil {
						t.Fatal("expected an error, but none occurred")
					} else {
						t.Logf("OK error: %v", err)
					}
				})
			}
		})
	}
}

func TestPrefixInformationUnmarshalPrefixLength(t *testing.T) {
	// Assume that unmarshaling ignores any prefix bits longer than the
	// specified length.
	var (
		prefix = netip.MustParseAddr("2001:db8::")
		l      = uint8(16)
		want   = netip.MustParseAddr("2001::")
	)

	bs := [][]byte{
		// Option type and length.
		{0x03, 0x04},
		// Prefix Length, shorter than the prefix itself, so the prefix
		// should be cut off.
		{l},
		// Flags, O and A set.
		{0xc0},
		// Valid lifetime.
		{0x00, 0x00, 0x02, 0x58},
		// Preferred lifetime.
		{0x00, 0x00, 0x04, 0xb0},
		// Reserved.
		{0x00, 0x00, 0x00, 0x00},
		// Prefix.
		prefix.AsSlice(),
	}

	pi := new(PrefixInformation)
	if err := pi.unmarshal(ndptest.Merge(bs)); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}

	// Assume that unmarshaling ignores any prefix bits longer than the
	// specified length.
	if diff := cmp.Diff(want, pi.Prefix, cmp.Comparer(addrEqual)); diff != "" {
		t.Fatalf("unexpected prefix (-want +got):\n%s", diff)
	}
}

// TestPrefixRouteInformationMarshalValidation verifies that marshaling a
// PrefixInformation or RouteInformation option rejects values which cannot
// be represented on the wire, instead of silently encoding a different
// prefix, preference, or lifetime than the caller supplied. It also
// verifies that a PrefixInformation with a prefix length above 128 is
// rejected when parsing.
func TestPrefixRouteInformationMarshalValidation(t *testing.T) {
	v6 := netip.MustParseAddr("2001:db8::")
	v4 := netip.MustParseAddr("192.0.2.0")

	tests := []struct {
		name string
		o    Option
	}{
		{
			name: "prefix information IPv4 prefix",
			o:    &PrefixInformation{PrefixLength: 24, Prefix: v4},
		},
		{
			name: "prefix information invalid prefix",
			o:    &PrefixInformation{PrefixLength: 64},
		},
		{
			name: "prefix information prefix length above 128",
			o:    &PrefixInformation{PrefixLength: 129, Prefix: v6},
		},
		{
			name: "prefix information negative valid lifetime",
			o: &PrefixInformation{
				PrefixLength: 64, Prefix: v6, ValidLifetime: -time.Second,
			},
		},
		{
			name: "prefix information valid lifetime above infinity",
			o: &PrefixInformation{
				PrefixLength: 64, Prefix: v6, ValidLifetime: Infinity + time.Second,
			},
		},
		{
			name: "prefix information negative preferred lifetime",
			o: &PrefixInformation{
				PrefixLength: 64, Prefix: v6, PreferredLifetime: -time.Second,
			},
		},
		{
			name: "route information IPv4 prefix",
			o:    &RouteInformation{PrefixLength: 24, Prefix: v4},
		},
		{
			name: "route information reserved preference",
			o: &RouteInformation{
				PrefixLength: 64, Prefix: v6, Preference: prfReserved,
			},
		},
		{
			name: "route information unknown preference",
			o: &RouteInformation{
				PrefixLength: 64, Prefix: v6, Preference: Preference(4),
			},
		},
		{
			name: "route information negative lifetime",
			o: &RouteInformation{
				PrefixLength: 64, Prefix: v6, RouteLifetime: -time.Second,
			},
		},
		{
			name: "route information lifetime above infinity",
			o: &RouteInformation{
				PrefixLength: 64, Prefix: v6, RouteLifetime: Infinity + time.Second,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tt.o.marshal(); err == nil {
				t.Fatal("marshal succeeded, want error")
			}
		})
	}

	// A wire PrefixInformation with a prefix length above 128 is invalid.
	raw := &RawOption{Type: optPrefixInformation, Length: piOptLen, Value: make([]byte, 30)}
	raw.Value[0] = 200
	copy(raw.Value[14:30], v6.AsSlice())
	b, err := raw.marshal()
	if err != nil {
		t.Fatalf("failed to marshal raw option: %v", err)
	}
	if _, err := parseOptions(b); err == nil {
		t.Fatal("parseOptions succeeded for /200 prefix information, want error")
	}
}

func TestRouteInformationUnmarshalPrefixLength(t *testing.T) {
	// This route prefix easily fits in 2 bytes, but this test will also verify
	// it can be decoded from 3 bytes due to device behaviors seen in the wild.
	var (
		prefix       = netip.MustParseAddr("2001:db8::")
		mask   uint8 = 64
	)

	tests := []struct {
		name   string
		length uint8
		idx    int
	}{
		{
			name:   "length 2",
			length: 2,
			idx:    net.IPv6len / 2,
		},
		{
			name:   "length 3",
			length: 3,
			idx:    net.IPv6len,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bs := [][]byte{
				// Option type and length. Note that a /64 would normally
				// fit in length 2, but this option was received with padding
				// resulting in length 3.
				{24, tt.length},
				// Prefix length.
				{mask},
				// Preference.
				{0x00},
				// Route lifetime.
				ndptest.Zero(4),
				// Prefix, possibly in a shortened form.
				prefix.AsSlice()[:tt.idx],
			}

			ri := new(RouteInformation)
			if err := ri.unmarshal(ndptest.Merge(bs)); err != nil {
				t.Fatalf("failed to unmarshal: %v", err)
			}

			want := &RouteInformation{
				PrefixLength: mask,
				Prefix:       prefix,
			}

			if diff := cmp.Diff(want, ri, cmp.Comparer(addrEqual)); diff != "" {
				t.Fatalf("unexpected route information (-want +got):\n%s", diff)
			}
		})
	}
}

func TestRouteInformationUnmarshalPartialPrefix(t *testing.T) {
	// Every bit of the prefix field is set on the wire. The bits of a partial
	// byte within the prefix length must be kept, and the reserved bits after
	// the prefix length must be ignored.
	tests := []struct {
		name   string
		length uint8
		mask   uint8
		want   netip.Addr
	}{
		{
			name:   "/1",
			length: 2,
			mask:   1,
			want:   netip.MustParseAddr("8000::"),
		},
		{
			name:   "/60",
			length: 2,
			mask:   60,
			want:   netip.MustParseAddr("ffff:ffff:ffff:fff0::"),
		},
		{
			name:   "/60, length 3",
			length: 3,
			mask:   60,
			want:   netip.MustParseAddr("ffff:ffff:ffff:fff0::"),
		},
		{
			name:   "/65",
			length: 3,
			mask:   65,
			want:   netip.MustParseAddr("ffff:ffff:ffff:ffff:8000::"),
		},
		{
			name:   "/127",
			length: 3,
			mask:   127,
			want:   netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bs := [][]byte{
				// Option type and length.
				{24, tt.length},
				// Prefix length.
				{tt.mask},
				// Preference.
				{0x00},
				// Route lifetime.
				ndptest.Zero(4),
				// Prefix, with every reserved bit set.
				bytes.Repeat([]byte{0xff}, int(tt.length-1)*8),
			}

			ri := new(RouteInformation)
			if err := ri.unmarshal(ndptest.Merge(bs)); err != nil {
				t.Fatalf("failed to unmarshal: %v", err)
			}

			want := &RouteInformation{
				PrefixLength: tt.mask,
				Prefix:       tt.want,
			}

			if diff := cmp.Diff(want, ri, cmp.Comparer(addrEqual)); diff != "" {
				t.Fatalf("unexpected route information (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNewCaptivePortal(t *testing.T) {
	// Only an IP address literal as the host or a path element is refused.
	// One which appears anywhere else in the URI is left alone.
	tests := []struct {
		name, uri string
	}{
		{
			name: "DNS host",
			uri:  "https://portal.example.com/portal",
		},
		{
			name: "DNS host and port",
			uri:  "https://portal.example.com:8443/portal",
		},
		{
			name: "DNS host with IPv4 labels",
			uri:  "https://192.0.2.1.example.com/portal",
		},
		{
			name: "IPv4 user info",
			uri:  "https://192.0.2.1@portal.example.com/portal",
		},
		{
			name: "IPv4 query",
			uri:  "https://portal.example.com/portal?ip=192.0.2.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cp, err := NewCaptivePortal(tt.uri)
			if err != nil {
				t.Fatalf("failed to create captive portal: %v", err)
			}

			if diff := cmp.Diff(tt.uri, cp.URI); diff != "" {
				t.Fatalf("unexpected URI (-want +got):\n%s", diff)
			}
		})
	}
}

func TestNewCaptivePortalErrors(t *testing.T) {
	tests := []struct {
		name, uri string
	}{
		{
			name: "bad URI",
			uri:  "%#x",
		},
		{
			name: "long URI",
			uri:  strings.Repeat("x", 256),
		},
		{
			name: "IPv4",
			uri:  "192.0.2.0",
		},
		{
			name: "IPv4 path",
			uri:  "192.0.2.0/portal",
		},
		{
			name: "IPv6",
			uri:  "2001:db8::1",
		},
		{
			name: "IPv6 path",
			uri:  "2001:db8::1/portal",
		},
		{
			name: "IPv4 host",
			uri:  "https://192.0.2.1/portal",
		},
		{
			name: "IPv4 host and port",
			uri:  "https://192.0.2.1:443/portal",
		},
		{
			name: "IPv4 host, no scheme",
			uri:  "//192.0.2.1/portal",
		},
		{
			name: "IPv6 host",
			uri:  "https://[2001:db8::1]/portal",
		},
		{
			name: "IPv6 host and port",
			uri:  "https://[2001:db8::1]:443/portal",
		},
		{
			name: "IPv4-mapped IPv6 host",
			uri:  "https://[::ffff:192.0.2.1]/portal",
		},
		{
			name: "IPv6 host with zone",
			uri:  "https://[fe80::1%25eth0]/portal",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewCaptivePortal(tt.uri)
			if err == nil {
				t.Fatalf("expected an error for URI %q, but got none", tt.uri)
			}

			t.Logf("err: %v", err)
		})
	}
}

func TestPREF64LifetimeRounding(t *testing.T) {
	// The lifetime is encoded in units of 8 seconds. One just short of
	// halfway past the maximum rounds down to the maximum instead of being
	// rejected.
	p := &PREF64{
		Prefix:   netip.MustParsePrefix("2001:db8::/96"),
		Lifetime: (8*8191+4)*time.Second - time.Nanosecond,
	}

	b, err := p.marshal()
	if err != nil {
		t.Fatalf("failed to marshal: %v", err)
	}

	var got PREF64
	if err := got.unmarshal(b); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}

	if want := 8 * 8191 * time.Second; got.Lifetime != want {
		t.Fatalf("unexpected lifetime: got %s, want %s", got.Lifetime, want)
	}
}

func llaTests() []optionSub {
	return []optionSub{
		{
			name: "bad, invalid direction",
			os: []Option{
				&LinkLayerAddress{
					Direction: 10,
				},
			},
		},
		{
			name: "bad, invalid address",
			os: []Option{
				&LinkLayerAddress{
					Direction: Source,
					Addr:      net.HardwareAddr{0xde, 0xad, 0xbe, 0xef},
				},
			},
		},
		{
			name: "ok, source",
			os: []Option{
				&LinkLayerAddress{
					Direction: Source,
					Addr:      ndptest.MAC,
				},
			},
			bs: [][]byte{
				{0x01, 0x01},
				ndptest.MAC,
			},
			ok: true,
		},
		{
			name: "ok, target",
			os: []Option{
				&LinkLayerAddress{
					Direction: Target,
					Addr:      ndptest.MAC,
				},
			},
			bs: [][]byte{
				{0x02, 0x01},
				ndptest.MAC,
			},
			ok: true,
		},
	}
}

func piTests() []optionSub {
	return []optionSub{
		{
			name: "bad, prefix length",
			os: []Option{
				&PrefixInformation{
					// Host IP specified.
					PrefixLength: 64,
					Prefix:       ndptest.IP,
				},
			},
		},
		{
			name: "ok",
			os: []Option{
				&PrefixInformation{
					// Prefix IP specified.
					PrefixLength:                   32,
					OnLink:                         true,
					AutonomousAddressConfiguration: true,
					ValidLifetime:                  Infinity,
					PreferredLifetime:              20 * time.Minute,
					Prefix:                         ndptest.Prefix,
				},
			},
			bs: [][]byte{
				// Option type and length.
				{0x03, 0x04},
				// Prefix Length.
				{32},
				// Flags, O and A set.
				{0xc0},
				// Valid lifetime.
				{0xff, 0xff, 0xff, 0xff},
				// Preferred lifetime.
				{0x00, 0x00, 0x04, 0xb0},
				// Reserved.
				{0x00, 0x00, 0x00, 0x00},
				// Prefix.
				ndptest.Prefix.AsSlice(),
			},
			ok: true,
		},
	}
}

func riTests() []optionSub {
	return []optionSub{
		{
			name: "bad, prefix length",
			os: []Option{
				&RouteInformation{
					// Host IP specified.
					PrefixLength: 64,
					Prefix:       ndptest.IP,
				},
			},
		},
		{
			name: "bad, prefix invalid",
			os: []Option{
				&RouteInformation{
					// Host IP specified.
					PrefixLength: 255,
				},
			},
		},
		{
			name: "ok /0",
			os: []Option{
				&RouteInformation{
					PrefixLength:  0,
					Preference:    High,
					RouteLifetime: Infinity,
					Prefix:        netip.IPv6Unspecified(),
				},
			},
			bs: [][]byte{
				// Option type and length.
				{24, 0x01},
				// Prefix length.
				{0},
				// Preference.
				{0x08},
				// Route lifetime.
				{0xff, 0xff, 0xff, 0xff},
			},
			ok: true,
		},
		{
			name: "ok /64",
			os: []Option{
				&RouteInformation{
					PrefixLength:  64,
					Preference:    Low,
					RouteLifetime: 1 * time.Second,
					Prefix:        ndptest.Prefix,
				},
			},
			bs: [][]byte{
				// Option type and length.
				{24, 0x02},
				// Prefix length.
				{64},
				// Preference.
				{0x18},
				// Route lifetime.
				{0x00, 0x00, 0x00, 0x01},
				// Prefix, second half omitted due to /64 length.
				{0x20, 0x1, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00},
			},
			ok: true,
		},
		{
			name: "ok /96",
			os: []Option{
				&RouteInformation{
					PrefixLength:  96,
					Preference:    Medium,
					RouteLifetime: 255 * time.Second,
					Prefix:        ndptest.Prefix,
				},
			},
			bs: [][]byte{
				// Option type and length.
				{24, 0x03},
				// Prefix length.
				{96},
				// Preference.
				{0x00},
				// Route lifetime.
				{0x00, 0x00, 0x00, 0xff},
				// Prefix, full size due to /96 length.
				{0x20, 0x1, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00},
				ndptest.Zero(8),
			},
			ok: true,
		},
	}
}

func roTests() []optionSub {
	return []optionSub{
		{
			name: "bad, length",
			os: []Option{
				&RawOption{
					Type:   1,
					Length: 1,
					Value:  ndptest.Zero(7),
				},
			},
		},
		{
			name: "ok",
			os: []Option{
				&RawOption{
					Type:   10,
					Length: 2,
					Value:  ndptest.Zero(14),
				},
			},
			bs: [][]byte{
				{0x0a, 0x02},
				ndptest.Zero(14),
			},
			ok: true,
		},

		{
			name: "ok, length 32",
			os: []Option{
				&RawOption{
					Type:   10,
					Length: 32,
					Value:  ndptest.Zero(254),
				},
			},
			bs: [][]byte{
				{0x0a, 32},
				ndptest.Zero(254),
			},
			ok: true,
		},
		{
			name: "ok, maximum length",
			os: []Option{
				&RawOption{
					Type:   10,
					Length: 255,
					Value:  ndptest.Zero(2038),
				},
			},
			bs: [][]byte{
				{0x0a, 255},
				ndptest.Zero(2038),
			},
			ok: true,
		},
	}
}

func rdnssTests() []optionSub {
	var (
		first  = netip.MustParseAddr("2001:db8::1")
		second = netip.MustParseAddr("2001:db8::2")
	)

	// Sixteen servers fill an option of 33 units.
	var (
		many      []netip.Addr
		manyBytes = [][]byte{
			{25, 33},
			{0x00, 0x00},
			{0x00, 0x00, 0x0e, 0x10},
		}
	)

	for i := 1; i <= 16; i++ {
		s := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 15: byte(i)})

		many = append(many, s)
		manyBytes = append(manyBytes, s.AsSlice())
	}

	return []optionSub{
		{
			name: "bad, no servers",
			os: []Option{
				&RecursiveDNSServer{
					Lifetime: 1 * time.Second,
				},
			},
		},
		{
			name: "ok, one server",
			os: []Option{
				&RecursiveDNSServer{
					Lifetime: 1 * time.Hour,
					Servers:  []netip.Addr{first},
				},
			},
			bs: [][]byte{
				{25, 3},
				{0x00, 0x00},
				{0x00, 0x00, 0x0e, 0x10},
				first.AsSlice(),
			},
			ok: true,
		},
		{
			name: "ok, two servers",
			os: []Option{
				&RecursiveDNSServer{
					Lifetime: 24 * time.Hour,
					Servers:  []netip.Addr{first, second},
				},
			},
			bs: [][]byte{
				{25, 5},
				{0x00, 0x00},
				{0x00, 0x01, 0x51, 0x80},
				first.AsSlice(),
				second.AsSlice(),
			},
			ok: true,
		},

		{
			name: "ok, sixteen servers",
			os: []Option{
				&RecursiveDNSServer{
					Lifetime: 1 * time.Hour,
					Servers:  many,
				},
			},
			bs: manyBytes,
			ok: true,
		},
	}
}

func raFlagsExtensionTests() []optionSub {
	return []optionSub{
		{
			name: "bad, no flags",
			os: []Option{
				&RAFlagsExtension{},
			},
		},
		{
			name: "bad, zero flags",
			os: []Option{
				&RAFlagsExtension{
					Flags: RAFlags(ndptest.Zero(6)),
				},
			},
		},
		{
			name: "bad, short padding",
			os: []Option{
				&RAFlagsExtension{
					Flags: RAFlags{
						0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
						0x00,
					},
				},
			},
		},
		{
			name: "ok, length 1",
			os: []Option{
				&RAFlagsExtension{
					Flags: RAFlags{0x80, 0x00, 0x00, 0x00, 0x00, 0x00},
				},
			},
			bs: [][]byte{
				{26, 1},
				// Short values.
				{128, 0, 0, 0, 0, 0},
			},
			ok: true,
		},
		{
			name: "ok, length 2",
			os: []Option{
				&RAFlagsExtension{
					Flags: RAFlags{
						0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
						0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
					},
				},
			},
			bs: [][]byte{
				{26, 2},
				// Short values.
				{
					128, 0, 0, 0, 0, 0,
					0, 0, 0, 0, 0, 0, 0, 0,
				},
			},
			ok: true,
		},

		{
			name: "ok, length 32",
			os: []Option{
				&RAFlagsExtension{
					Flags: RAFlags(append([]byte{0x80}, ndptest.Zero(253)...)),
				},
			},
			bs: [][]byte{
				{26, 32},
				{0x80},
				ndptest.Zero(253),
			},
			ok: true,
		},
	}
}

func dnsslTests() []optionSub {
	// Four domains with a first label of the maximum size fill an option of
	// 38 units.
	var (
		long      []string
		longBytes = [][]byte{
			{31, 38},
			// Reserved.
			{0x00, 0x00},
			// Lifetime.
			{0x00, 0x00, 0x0e, 0x10},
		}
	)

	for _, c := range []string{"a", "b", "c", "d"} {
		label := strings.Repeat(c, 63)

		long = append(long, label+".example")
		longBytes = append(longBytes, []byte{63}, []byte(label), []byte{7}, []byte("example"), []byte{0x00})
	}

	// Padding.
	longBytes = append(longBytes, ndptest.Zero(4))

	return []optionSub{
		{
			name: "bad, no domains",
			os: []Option{
				&DNSSearchList{
					Lifetime: 1 * time.Second,
				},
			},
		},
		{
			name: "ok, one domain",
			os: []Option{
				&DNSSearchList{
					Lifetime:    1 * time.Hour,
					DomainNames: []string{"example.com"},
				},
			},
			bs: [][]byte{
				{31, 3},
				// Reserved.
				{0x00, 0x00},
				// Lifetime.
				{0x00, 0x00, 0x0e, 0x10},
				// Labels.
				{7},
				[]byte("example"),
				{3},
				[]byte("com"),
				{0x00},
				// Padding.
				ndptest.Zero(3),
			},
			ok: true,
		},
		{
			name: "ok, multiple servers",
			os: []Option{
				&DNSSearchList{
					Lifetime: 1 * time.Hour,
					DomainNames: []string{
						"example.com",
						"foo.example.com",
						"bar.foo.example.com",
					},
				},
			},
			bs: [][]byte{
				{31, 8},
				// Reserved.
				{0x00, 0x00},
				// Lifetime.
				{0x00, 0x00, 0x0e, 0x10},
				// Labels.
				{7},
				[]byte("example"),
				{3},
				[]byte("com"),
				{0x00},
				{3},
				[]byte("foo"),
				{7},
				[]byte("example"),
				{3},
				[]byte("com"),
				{0x00},
				{3},
				[]byte("bar"),
				{3},
				[]byte("foo"),
				{7},
				[]byte("example"),
				{3},
				[]byte("com"),
				{0x00},
				// Padding.
				ndptest.Zero(5),
			},
			ok: true,
		},
		{
			name: "ok, punycode domain",
			os: []Option{
				&DNSSearchList{
					Lifetime:    1 * time.Hour,
					DomainNames: []string{"😃.example.com"},
				},
			},
			bs: [][]byte{
				{31, 4},
				// Reserved.
				{0x00, 0x00},
				// Lifetime.
				{0x00, 0x00, 0x0e, 0x10},
				// Labels.
				{8},
				[]byte("xn--h28h"),
				{7},
				[]byte("example"),
				{3},
				[]byte("com"),
				{0x00},
				// Padding.
				ndptest.Zero(2),
			},
			ok: true,
		},

		{
			name: "ok, long domains",
			os: []Option{
				&DNSSearchList{
					Lifetime:    1 * time.Hour,
					DomainNames: long,
				},
			},
			bs: longBytes,
			ok: true,
		},
	}
}

func cpTests() []optionSub {
	urnBytes := [][]byte{
		{37, 5},
		// URI.
		[]byte(Unrestricted),
		// Padding.
		ndptest.Zero(2),
	}

	// The longest URI the constructor accepts, which fills an option of 33
	// units.
	long := "https://example.com/" + strings.Repeat("x", 235)

	return []optionSub{
		// Some of these cases are not permitted by the constructor; create them
		// manually. The RFC says "SHOULD NOT" but not "MUST NOT".
		{
			name: "bad, empty",
			os:   []Option{&CaptivePortal{URI: ""}},
		},
		{
			name: "ok, IP",
			os:   []Option{&CaptivePortal{URI: "2001:db8::1"}},
			bs: [][]byte{
				{37, 2},
				// URI.
				[]byte("2001:db8::1"),
				// Padding.
				ndptest.Zero(3),
			},
			ok: true,
		},
		{
			name: "ok, no padding",
			os:   []Option{mustCaptivePortal("urn:xx")},
			bs: [][]byte{
				{37, 1},
				// URI.
				{'u', 'r', 'n', ':', 'x', 'x'},
			},
			ok: true,
		},
		{
			name: "ok, padding",
			os:   []Option{mustCaptivePortal(Unrestricted)},
			bs:   urnBytes,
			ok:   true,
		},
		{
			name: "ok, default URN",
			os:   []Option{mustCaptivePortal("")},
			bs:   urnBytes,
			ok:   true,
		},

		{
			name: "bad, too long",
			os:   []Option{&CaptivePortal{URI: strings.Repeat("x", 2039)}},
		},
		{
			name: "ok, longest constructor URI",
			os:   []Option{mustCaptivePortal(long)},
			bs: [][]byte{
				{37, 33},
				// URI.
				[]byte(long),
				// Padding.
				ndptest.Zero(7),
			},
			ok: true,
		},
	}
}

func pref64Tests() []optionSub {
	return []optionSub{
		{
			name: "bad, invalid prefix size",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/33"),
					Lifetime: time.Duration(0),
				},
			},
		},
		{
			name: "bad, invalid lifetime",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/32"),
					Lifetime: time.Hour * 24,
				},
			},
		},
		{
			name: "bad, negative lifetime rounded to zero",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/96"),
					Lifetime: -time.Nanosecond,
				},
			},
		},
		{
			name: "bad, lifetime wraps to zero",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/96"),
					Lifetime: time.Second * 8 * 65536,
				},
			},
		},
		{
			name: "bad, lifetime wraps to valid value",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/96"),
					Lifetime: time.Second * 8 * (65536 + 8191),
				},
			},
		},
		{
			name: "bad, rounded lifetime exceeds maximum",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/96"),
					Lifetime: time.Second * (8*8191 + 4),
				},
			},
		},
		{
			name: "ok, zero lifetime",
			os: []Option{
				&PREF64{Prefix: netip.MustParsePrefix("2001:db8::/96")},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0x00, 0x00, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, smallest prefix, max lifetime",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/96"),
					Lifetime: time.Second * 8 * 8191,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0xff, 0xf8, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, /64 prefix",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/64"),
					Lifetime: time.Second * 8 * 8191,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0xff, 0xf9, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, /56 prefix",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/56"),
					Lifetime: time.Second * 8 * 8191,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0xff, 0xfa, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, /48 prefix",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/48"),
					Lifetime: time.Second * 8 * 8191,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0xff, 0xfb, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, /40 prefix",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/40"),
					Lifetime: time.Second * 8 * 8191,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0xff, 0xfc, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
		{
			name: "ok, maximum prefix, small lifetime",
			os: []Option{
				&PREF64{
					Prefix:   netip.MustParsePrefix("2001:db8::/32"),
					Lifetime: time.Minute * 10,
				},
			},
			bs: [][]byte{
				{0x26, 0x02}, {
					0x02, 0x5d, 0x20, 0x01, 0x0d, 0xb8, 0x00,
					0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				},
			},
			ok: true,
		},
	}
}

func nonceTests() []optionSub {
	nonce := NewNonce()

	return []optionSub{
		{
			name: "bad, empty",
			os:   []Option{&Nonce{}},
		},
		{
			name: "bad, unaligned",
			os:   []Option{&Nonce{b: []byte{0xff}}},
		},
		{
			name: "ok, minimum length",
			os:   []Option{&Nonce{b: make([]byte, 6)}},
			bs: [][]byte{
				{14, 1},
				// Nonce.
				ndptest.Zero(6),
			},
			ok: true,
		},
		{
			name: "ok, larger length",
			os:   []Option{&Nonce{b: make([]byte, 14)}},
			bs: [][]byte{
				{14, 2},
				// Nonce.
				ndptest.Zero(14),
			},
			ok: true,
		},
		{
			name: "ok, random",
			os:   []Option{nonce},
			bs: [][]byte{
				{14, 1},
				// Nonce.
				nonce.b,
			},
			ok: true,
		},

		{
			name: "ok, length 32",
			os:   []Option{&Nonce{b: make([]byte, 254)}},
			bs: [][]byte{
				{14, 32},
				// Nonce.
				ndptest.Zero(254),
			},
			ok: true,
		},
	}
}

func mustCaptivePortal(uri string) *CaptivePortal {
	cp, err := NewCaptivePortal(uri)
	if err != nil {
		panicf("failed to parse captive portal URI: %v", err)
	}

	return cp
}
