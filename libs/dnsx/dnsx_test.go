package dnsx

import (
	"encoding/json"
	"testing"
	"time"

	miekgdns "github.com/miekg/dns"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

// QueryOne indexes QuestionTypes[0]; with no question types configured it
// panics. Trace already rejects this case with an error, so QueryOne must
// behave the same way.
func TestQueryOneRequiresQuestionTypes(t *testing.T) {
	d, err := New(Options{
		BaseResolvers: DefaultResolvers,
		MaxRetries:    1,
		Timeout:       time.Second,
	})
	require.NoError(t, err)
	require.Empty(t, d.Options.QuestionTypes)

	require.NotPanics(t, func() {
		_, _ = d.QueryOne("example.com")
	})
	_, err = d.QueryOne("example.com")
	require.Error(t, err, "QueryOne with no question types must return an error, not panic")
}

func TestResponseDataJSONNilAndNonMutating(t *testing.T) {
	var nilResp *ResponseData
	_, err := nilResp.JSON()
	require.Error(t, err)

	withoutDNSData := &ResponseData{QueryTime: "1ms"}
	out, err := withoutDNSData.JSON(WithoutAllRecords())
	require.NoError(t, err)

	var decoded map[string]any
	require.NoError(t, json.Unmarshal([]byte(out), &decoded))
	require.Equal(t, "1ms", decoded["query-time"])

	rawMsg := &miekgdns.Msg{}
	allRecs := []string{"example.com. 60 IN A 1.1.1.1"}
	resp := &ResponseData{
		DNSData: &retryabledns.DNSData{
			Host:       "example.com",
			AllRecords: allRecs,
			RawResp:    rawMsg,
		},
	}

	out, err = resp.JSON(WithoutAllRecords())
	require.NoError(t, err)

	decoded = nil
	require.NoError(t, json.Unmarshal([]byte(out), &decoded))
	_, exists := decoded["all"]
	require.False(t, exists, "expected all records to be omitted from JSON output")
	require.NotContains(t, decoded, "raw_resp", "JSON() must strip RawResp from the output")
	require.Equal(t, rawMsg, resp.RawResp, "JSON() must not mutate caller RawResp")
	require.Len(t, resp.AllRecords, 1, "JSON(WithoutAllRecords()) must not mutate caller AllRecords")
}

// The counts are set only when the answer was cut, so an ordinary host keeps the
// text output it had and a partial enrichment says so where -silent drops the
// notice.
func TestAsnResponseStringReportsACutEnrichment(t *testing.T) {
	plain := &AsnResponse{AsNumber: "AS15133", AsName: "EDGECAST", AsCountry: "US"}
	if got, want := plain.String(), "[AS15133, EDGECAST, US]"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}

	cut := &AsnResponse{AsNumber: "AS15133", AsName: "EDGECAST", AsCountry: "US", AsAddressesTotal: 150, AsAddressesLookedUp: 100}
	if got, want := cut.String(), "[AS15133, EDGECAST, US] [100 of 150 addresses]"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}
