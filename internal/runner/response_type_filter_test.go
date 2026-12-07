package runner

import (
	"testing"

	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestParseResponseTypeFilter(t *testing.T) {
	types, err := parseResponseTypeFilter(" A, cname ,,MX")
	require.NoError(t, err)
	require.Equal(t, []string{"a", "cname", "mx"}, types)

	for _, input := range []string{"foo", "a,foo", "any"} {
		_, err := parseResponseTypeFilter(input)
		require.Error(t, err, input)
		require.Contains(t, err.Error(), "invalid response type filter value")
	}
}

func TestShouldSkipRecordChecksEveryType(t *testing.T) {
	r := &Runner{options: &Options{responseTypeFilterMap: []string{"foo", "a"}}}
	withA := &dnsx.ResponseData{DNSData: &retryabledns.DNSData{A: []string{"192.0.2.1"}}}
	require.True(t, r.shouldSkipRecord(withA))
}
