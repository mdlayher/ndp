package ndp

import (
	"fmt"
)

// fuzz is a shared function for go-fuzz and tests that verify go-fuzz bugs
// are fixed.
func fuzz(data []byte) int {
	m, err := ParseMessage(data)
	if err != nil {
		return 0
	}

	b2, err := MarshalMessage(m)
	if err != nil {
		// RFC 5175, Section 4: an RA Flags Extension "MUST NOT be added to a
		// Router Advertisement message if no flags in the option are set."
		// Parsing accepts such an option and marshaling refuses it by design,
		// so the round trip does not apply.
		if hasEmptyRAFlags(m) {
			return 0
		}

		panic(fmt.Sprintf("failed to marshal: %v", err))
	}

	if _, err := ParseMessage(b2); err != nil {
		panic(fmt.Sprintf("failed to parse: %v", err))
	}

	return 1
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

	for _, o := range opts {
		ra, ok := o.(*RAFlagsExtension)
		if !ok {
			continue
		}

		var set bool
		for _, b := range ra.Flags {
			if b != 0x00 {
				set = true
				break
			}
		}
		if !set {
			return true
		}
	}

	return false
}
