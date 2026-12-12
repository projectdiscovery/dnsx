package dnsx

import (
	"testing"

	miekgdns "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// StringToRequestType must cover every record type dnsx can query: the CLI
// exposes -caa and retryabledns answers CAA questions, so converting "CAA"
// must not fail.
func TestStringToRequestType(t *testing.T) {
	expected := map[string]uint16{
		"A":     miekgdns.TypeA,
		"AAAA":  miekgdns.TypeAAAA,
		"NS":    miekgdns.TypeNS,
		"CNAME": miekgdns.TypeCNAME,
		"SOA":   miekgdns.TypeSOA,
		"PTR":   miekgdns.TypePTR,
		"ANY":   miekgdns.TypeANY,
		"MX":    miekgdns.TypeMX,
		"TXT":   miekgdns.TypeTXT,
		"SRV":   miekgdns.TypeSRV,
		"CAA":   miekgdns.TypeCAA,
	}
	for name, expectedType := range expected {
		got, err := StringToRequestType(name)
		require.NoError(t, err, "record type %s must be supported", name)
		require.Equal(t, expectedType, got, "record type %s", name)

		// case and surrounding whitespace must not matter
		got, err = StringToRequestType(" " + string(name[0]+'a'-'A') + name[1:] + " ")
		require.NoError(t, err, "record type %s must be case-insensitive", name)
		require.Equal(t, expectedType, got, "record type %s", name)
	}

	_, err := StringToRequestType("BOGUS")
	require.Error(t, err)
}
