package ndp

import (
	"slices"
	"testing"
)

// FuzzParseMessage checks that any message which parses also marshals, and
// that the marshaled bytes parse again.
func FuzzParseMessage(f *testing.F) {
	// Inputs which once broke the round trip.
	seeds := []struct {
		name string
		s    string
	}{
		{
			name: "parse option length",
			s:    "\x86000000000000000\x01\xc0",
		},
		{
			name: "prefix information length",
			s: "\x86000000000000000\x03\x0100" +
				"0000",
		},
		{
			name: "raw option marshal symmetry",
			s: "\x860000000000000000!00" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000",
		},
		{
			name: "rdnss no servers",
			s:    "\x850000000\x19\x01000000",
		},
		{
			name: "dnssl bad domain",
			s: "\x850000000\x1f\x02000000\x02.0\x01" +
				"0\x00\x000",
		},
		{
			name: "dnssl length padding",
			s: "\x86000000000000000\x1f\b00" +
				"0000\x010\x010\x010\x1d000000000" +
				"00000000000000000000" +
				"\x010\x010\x00\x0000000000000000",
		},
		{
			name: "dnssl early termination no padding",
			s: "\x850000000\x1f\f000000\x010\x010" +
				"\x0200\x00\x00000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"00000000000000000000" +
				"0000",
		},
		{
			name: "dnssl early termination one pad null",
			s: "\x850000000\x1f\a000000\x0200\x00" +
				"\t000000000\x00\x0000000000" +
				"00000000000000000000" +
				"0000",
		},
		{
			name: "dnssl punycode empty string",
			s: "\x850000000\x1f\x02000000\x04xn-" +
				"-\x00\x000",
		},
		{
			name: "dnssl with spaces",
			s: "\x850000000\x1f\x03000000\x05．" +
				"00\x010\x0500000\x00\x00",
		},
		{
			name: "dnssl not ASCII",
			s: "\x850000000\x1f\x02000000\x06．" +
				"000\x00",
		},
		{
			name: "dnssl decodes to empty string",
			s: "\x850000000\x1f\x02000000\x04xn-" +
				"-\x010\x00",
		},
		{
			name: "dnssl unicode replacement character",
			s: "\x850000000\x1f\x04000000\x010\x020" +
				"0\x0exn---00000H00F\x01@\x00\x00",
		},
		{
			name: "RA flags extension no flags set",
			s:    "\x850000000\x1a\x01\x00\x00\x00\x00\x00\x00",
		},
	}

	for _, s := range seeds {
		f.Add([]byte(s.s))
	}

	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := ParseMessage(b)
		if err != nil {
			return
		}

		b2, err := MarshalMessage(m)
		if err != nil {
			// RFC 5175, Section 4: an RA Flags Extension "MUST NOT be added
			// to a Router Advertisement message if no flags in the option
			// are set." Parsing accepts such an option and marshaling
			// refuses it by design, so the round trip does not apply.
			if hasEmptyRAFlags(m) {
				return
			}

			t.Fatalf("failed to marshal: %v", err)
		}

		if _, err := ParseMessage(b2); err != nil {
			t.Fatalf("failed to parse: %v", err)
		}
	})
}

// hasEmptyRAFlags reports whether m carries an RAFlagsExtension with no flags
// set.
func hasEmptyRAFlags(m Message) bool {
	var opts []Option
	switch m := m.(type) {
	case *RouterSolicitation:
		opts = m.Options
	case *RouterAdvertisement:
		opts = m.Options
	case *NeighborSolicitation:
		opts = m.Options
	case *NeighborAdvertisement:
		opts = m.Options
	}

	return slices.ContainsFunc(opts, func(o Option) bool {
		ra, ok := o.(*RAFlagsExtension)

		return ok && !slices.ContainsFunc(ra.Flags, func(b byte) bool { return b != 0 })
	})
}
