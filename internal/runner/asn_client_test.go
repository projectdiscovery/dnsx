package runner

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	gwriter "github.com/projectdiscovery/gologger/writer"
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

// The DNS client takes socks5h, asnmap only socks5. The dialer asnmap builds
// already lets the proxy resolve names.
func TestASNProxyURLTurnsSocks5hIntoSocks5(t *testing.T) {
	require.Equal(t, "socks5://127.0.0.1:1080", asnProxyURL("socks5h://127.0.0.1:1080"))
	require.Equal(t, "socks5://127.0.0.1:1080", asnProxyURL("socks5h://127.0.0.1"))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { _ = listener.Close() }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	r := &Runner{options: &Options{Proxy: "socks5h://" + listener.Addr().String()}}
	_, err = r.asnLookupClient()
	require.NoError(t, err)
}

type warningCounter struct {
	mu    sync.Mutex
	lines []string
}

func (w *warningCounter) Write(data []byte, _ levels.Level) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.lines = append(w.lines, string(data))
}

// A lookup that fails after the client was built, as with a proxy that wants a
// login, is reported once per scan with the first error, however many fail.
func TestASNLookupErrorIsReportedOncePerScan(t *testing.T) {
	var calls sync.WaitGroup
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer server.Close()

	t.Setenv("SERVER_URL", server.URL+"/")
	previousKey := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "test"
	defer func() { asnmap.PDCPApiKey = previousKey }()

	counter := &warningCounter{}
	gologger.DefaultLogger.SetWriter(counter)
	gologger.DefaultLogger.SetMaxLevel(levels.LevelWarning)
	defer gologger.DefaultLogger.SetWriter(gwriter.NewCLI())
	defer gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)

	r := &Runner{options: &Options{}}
	client, err := r.asnLookupClient()
	require.NoError(t, err)
	for i := 0; i < 8; i++ {
		calls.Add(1)
		go func() {
			defer calls.Done()
			if _, err := client.GetData("10.0.0.1"); err != nil {
				r.reportASNLookupError(err)
			}
		}()
	}
	calls.Wait()

	require.Len(t, counter.lines, 1)
	require.Contains(t, counter.lines[0], "500")
}
