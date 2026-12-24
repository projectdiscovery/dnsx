package runner

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/utils/auth/pdcp"
	"github.com/stretchr/testify/require"
)

func TestConfigurePDCPAuth(t *testing.T) {
	const (
		envKey = "11111111-1111-1111-1111-111111111111"
		cliKey = "22222222-2222-2222-2222-222222222222"
	)

	origAPIKey := asnmap.PDCPApiKey
	t.Cleanup(func() {
		asnmap.PDCPApiKey = origAPIKey
	})

	t.Run("cli key overrides pre-existing env api key", func(t *testing.T) {
		t.Setenv("PDCP_API_KEY", envKey)
		asnmap.PDCPApiKey = envKey

		options := &Options{PdcpAuth: cliKey}
		options.configurePDCPAuth()

		require.Equal(t, cliKey, asnmap.PDCPApiKey)
	})

	t.Run("fresh setup applies cli key to asnmap client", func(t *testing.T) {
		tmpHome := t.TempDir()
		t.Setenv("HOME", tmpHome)
		t.Setenv("USERPROFILE", tmpHome)
		t.Setenv("PDCP_API_KEY", "")

		origPDCPDir := pdcp.PDCPDir
		origPDCPCredFile := pdcp.PDCPCredFile
		t.Cleanup(func() {
			pdcp.PDCPDir = origPDCPDir
			pdcp.PDCPCredFile = origPDCPCredFile
		})
		pdcp.PDCPDir = filepath.Join(tmpHome, ".pdcp")
		pdcp.PDCPCredFile = filepath.Join(pdcp.PDCPDir, "credentials.yaml")

		// ValidateAPIKey dials HTTPS with certificate verification and skips
		// retries on TLS verification errors, so a local TLS test server fails
		// fast without external traffic.
		pdcpServer := httptest.NewTLSServer(http.NotFoundHandler())
		pdcpServer.Config.ErrorLog = log.New(io.Discard, "", 0)
		t.Cleanup(pdcpServer.Close)
		t.Setenv("PDCP_API_SERVER", pdcpServer.URL)

		var gotAPIKey atomic.Value
		asnServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			gotAPIKey.Store(r.Header.Get("X-PDCP-Key"))
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`[{"first_ip":"1.1.1.0","last_ip":"1.1.1.255","asn":13335,"country":"US","org":"CLOUDFLARENET"}]`))
		}))
		t.Cleanup(asnServer.Close)
		t.Setenv("SERVER_URL", asnServer.URL)

		asnmap.PDCPApiKey = ""
		// Initialize the client before configurePDCPAuth, matching package init()
		// for asnmap.DefaultClient and mapcidr/asn.DefaultClient.
		client, err := asnmap.NewClient()
		require.NoError(t, err)

		options := &Options{PdcpAuth: cliKey}
		options.configurePDCPAuth()

		require.Equal(t, cliKey, asnmap.PDCPApiKey)

		results, err := client.GetData("1.1.1.1")
		require.NoError(t, err)
		require.Len(t, results, 1)
		require.Equal(t, cliKey, gotAPIKey.Load())
	})

	t.Run("unset auth preserves existing api key", func(t *testing.T) {
		asnmap.PDCPApiKey = envKey

		options := &Options{}
		options.configurePDCPAuth()

		require.Equal(t, envKey, asnmap.PDCPApiKey)
	})
}

func TestConfigureQueryOptionsReconResponseMode(t *testing.T) {
	t.Run("recon enables resp by default", func(t *testing.T) {
		options := &Options{QueryAll: true}
		options.configureQueryOptions()

		require.True(t, options.Response)
		require.False(t, options.ResponseOnly)
		require.True(t, options.A)
		require.True(t, options.AAAA)
		require.False(t, options.ANY)
	})

	t.Run("recon with resp-only does not enable resp", func(t *testing.T) {
		options := &Options{QueryAll: true, ResponseOnly: true}
		options.configureQueryOptions()

		require.False(t, options.Response)
		require.True(t, options.ResponseOnly)
		require.True(t, options.A)
		require.True(t, options.AAAA)
		require.False(t, options.ANY)
	})

	t.Run("recon preserves explicit resp and resp-only conflict", func(t *testing.T) {
		options := &Options{QueryAll: true, Response: true, ResponseOnly: true}
		options.configureQueryOptions()

		require.True(t, options.Response)
		require.True(t, options.ResponseOnly)
	})
}
