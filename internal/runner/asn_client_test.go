package runner

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/stretchr/testify/require"
)

// The lookup has to use the client the scan built, because that is the one
// that carries the proxy. The package-level client is built once, without it.
func TestLookupASNUsesTheClientTheScanBuilt(t *testing.T) {
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(`[{"first_ip":"10.0.0.0","last_ip":"10.255.255.255","asn":64500,"country":"US","org":"FAKE-AS"}]`))
	}))
	defer server.Close()

	t.Setenv("SERVER_URL", server.URL+"/")
	previousKey := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "test"
	defer func() { asnmap.PDCPApiKey = previousKey }()

	client, err := asnmap.NewClient()
	require.NoError(t, err)

	r := &Runner{asnClient: client}
	results, err := r.lookupASN("10.0.0.1")
	require.NoError(t, err)
	require.Len(t, results, 1)
	require.Equal(t, 64500, results[0].ASN)
	require.EqualValues(t, 1, hits.Load())
}

// The client is built once per scan and reused, so every lookup of a scan
// goes the same way.
func TestASNClientIsBuiltOncePerScan(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer server.Close()

	t.Setenv("SERVER_URL", server.URL+"/")
	previousKey := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "test"
	defer func() { asnmap.PDCPApiKey = previousKey }()

	r := &Runner{options: &Options{}}
	first, err := r.asnLookupClient()
	require.NoError(t, err)
	second, err := r.asnLookupClient()
	require.NoError(t, err)
	require.Same(t, first, second)
}

// A socks proxy written without a port means 1080 for the scan dialer, and has
// to mean the same for the ASN client, which dials the proxy itself to check it.
func TestASNProxyURL(t *testing.T) {
	require.Equal(t, "socks5://127.0.0.1:1080", asnProxyURL("socks5://127.0.0.1"))
	require.Equal(t, "socks5://127.0.0.1:9050", asnProxyURL("socks5://127.0.0.1:9050"))
	require.Equal(t, "socks5://user:pass@127.0.0.1:1080", asnProxyURL("socks5://user:pass@127.0.0.1"))
}
