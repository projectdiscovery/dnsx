package runner

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/retryabledns"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/stretchr/testify/require"
)

func TestRunnerRunReportsOutputWriteError(t *testing.T) {
	outputFile := "/dev/full"
	if runtime.GOOS == "darwin" {
		reader, writer, err := os.Pipe()
		require.NoError(t, err)
		require.NoError(t, reader.Close())
		t.Cleanup(func() { require.NoError(t, writer.Close()) })
		outputFile = fmt.Sprintf("/dev/fd/%d", writer.Fd())
	} else if runtime.GOOS != "linux" {
		t.Skip("requires /dev/full or /dev/fd")
	}

	hosts := filepath.Join(t.TempDir(), "hosts.txt")
	require.NoError(t, os.WriteFile(hosts, []byte("localhost\n"), 0600))
	r, err := New(&Options{
		Hosts: hosts, HostsFile: true, OutputFile: outputFile,
		Stream: true, Threads: 1, Retries: 1, Timeout: time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })

	require.ErrorContains(t, r.Run(), "write output")
}

func TestRunnerPrepareInputReportsReadError(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hm.Close()) })
	hosts := filepath.Join(t.TempDir(), "hosts.txt")
	require.NoError(t, os.WriteFile(hosts, []byte(strings.Repeat("a", 70*1024)), 0600))
	r := Runner{options: &Options{Hosts: hosts}, hm: hm}

	require.ErrorContains(t, r.prepareInput(), "token too long")
}

func TestRunnerPrepareInputReportsStorageError(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	require.NoError(t, hm.Close())
	r := Runner{options: &Options{Hosts: "localhost"}, hm: hm}

	require.Error(t, r.prepareInput())
}

func TestRunnerRunReportsStreamReadError(t *testing.T) {
	hosts := filepath.Join(t.TempDir(), "hosts.txt")
	require.NoError(t, os.WriteFile(hosts, []byte(strings.Repeat("a", 70*1024)), 0600))
	r, err := New(&Options{Hosts: hosts, Stream: true, Threads: 1, Retries: 1})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })

	require.ErrorContains(t, r.Run(), "token too long")
}

func TestRunner_singleDomain_prepareInput(t *testing.T) {
	options := &Options{
		Domains: "one.one.one.one",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	// call the prepareInput
	err = r.prepareInput()
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"one.one.one.one"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_domainWildCard_prepareInput(t *testing.T) {
	options := &Options{
		Domains:  "projectdiscovery.io",
		WordList: "jenkins,beta",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	// call the prepareInput
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip()
	}
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"jenkins.projectdiscovery.io", "beta.projectdiscovery.io"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_fuzzInput_prepareInput(t *testing.T) {
	options := &Options{
		Hosts:    "FUZZ.example.com",
		WordList: "a,b,c",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip()
	}
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"a.example.com", "b.example.com", "c.example.com"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_domainURLWordlist_prepareInput(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	defer func() { require.NoError(t, hm.Close()) }()
	r := Runner{
		options: &Options{
			Domains:  "https://example.com/login,example.org:443",
			WordList: "a,b",
		},
		hm: hm,
	}
	require.NoError(t, r.prepareInput())
	expected := []string{"a.example.com", "b.example.com", "a.example.org", "b.example.org"}
	require.ElementsMatch(t, expected, scanHMap(t, hm))
}

func TestRunner_internationalizedWordlist_prepareInput(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	defer func() { require.NoError(t, hm.Close()) }()
	r := Runner{
		options: &Options{
			Domains:  "münchen.de",
			WordList: "a,a\u200db",
		},
		hm: hm,
	}
	require.NoError(t, r.prepareInput())
	// a zero width joiner can't be converted, so the whole name is kept
	require.ElementsMatch(t, []string{"a.xn--mnchen-3ya.de", "a\u200db.münchen.de"}, scanHMap(t, hm))
}

// TestRunner_wordlistStreamingDedup_prepareInput ensures the streamed wordlist
// expansion still deduplicates entries (and does not buffer the whole product).
func TestRunner_wordlistStreamingDedup_prepareInput(t *testing.T) {
	options := &Options{
		Domains:  "example.com",
		WordList: "a,b,a,b,c",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip()
	}
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"a.example.com", "b.example.com", "c.example.com"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_cidrInput_prepareInput(t *testing.T) {
	options := &Options{
		Domains: "173.0.84.0/30",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	// call the prepareInput
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip()
	}
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"173.0.84.0", "173.0.84.1", "173.0.84.2", "173.0.84.3"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestPrepareInputCancelsProducerOnCIDRError(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	r := Runner{
		options: &Options{Domains: "173.0.84.0/29,example.com", MaxHosts: 4},
		hm:      hm,
	}

	done := make(chan error, 1)
	go func() {
		done <- r.prepareInput()
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		require.Contains(t, err.Error(), "-max-hosts")
	case <-time.After(2 * time.Second):
		t.Fatal("prepareInput blocked with an input producer still sending")
	}
}

func TestRunner_cidrInputRespectsMaxHosts(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	r := Runner{options: &Options{Domains: "173.0.84.0/29", MaxHosts: 4}, hm: hm}
	err = r.prepareInput()
	require.Error(t, err)
	require.Contains(t, err.Error(), "-max-hosts")
	require.Empty(t, scanHMap(t, r.hm))
}

func TestRunner_cidrUnlimitedByDefault(t *testing.T) {
	r := Runner{options: &Options{}}
	require.NoError(t, r.cidrWithinLimit("0.0.0.0/0"))
	require.NoError(t, r.cidrWithinLimit("2001:db8::/32"))
}

func TestRunner_maxHostsRejectsLargeCIDR(t *testing.T) {
	r := Runner{options: &Options{MaxHosts: 256}}
	require.Error(t, r.cidrWithinLimit("0.0.0.0/0"))
	require.Error(t, r.cidrWithinLimit("2001:db8::/32"))
	require.NoError(t, r.cidrWithinLimit("173.0.84.0/30"))
}

func TestRunner_maxHostsDisabledAllowsLargeCIDR(t *testing.T) {
	r := Runner{options: &Options{MaxHosts: -1}}
	require.NoError(t, r.cidrWithinLimit("0.0.0.0/0"))
}

func TestRunner_asnExpansionRespectsMaxHosts(t *testing.T) {
	_, network, err := net.ParseCIDR("10.0.0.0/8")
	require.NoError(t, err)
	r := Runner{options: &Options{MaxHosts: 65536}}
	err = r.asnWithinLimit("AS15169", []*net.IPNet{network})
	require.Error(t, err)
	require.Contains(t, err.Error(), "AS15169")

	_, small, err := net.ParseCIDR("173.0.84.0/30")
	require.NoError(t, err)
	require.NoError(t, r.asnWithinLimit("AS14421", []*net.IPNet{small}))
}

func TestRunner_asnInput_prepareInput(t *testing.T) {
	options := &Options{
		Domains: "AS14421",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip("skipping: ASN API key not configured")
	}
	require.Nil(t, err, "failed to prepare input")
	expectedOutputFile := "tests/AS14421.txt"
	// read the expected IPs from the file
	fileContent, err := os.ReadFile(expectedOutputFile)
	require.Nil(t, err, "could not read the expectedOutputFile file")
	expected := strings.Split(strings.ReplaceAll(string(fileContent), "\r\n", "\n"), "\n")
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func isUnauthorizedError(err error) bool {
	return err != nil && stringsutil.ContainsAny(err.Error(), "unauthorized")
}

func TestRunner_fileInput_prepareInput(t *testing.T) {
	options := &Options{
		Hosts: "tests/file_input.txt",
	}
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.Nil(t, err, "could not create hybrid map")
	r := Runner{
		options: options,
		hm:      hm,
	}
	// call the prepareInput
	err = r.prepareInput()
	if isUnauthorizedError(err) {
		t.Skip()
	}
	require.Nil(t, err, "failed to prepare input")
	expected := []string{"one.one.one.one", "example.com"}
	got := []string{}
	r.hm.Scan(func(k, v []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_hostsInput_prepareInput(t *testing.T) {
	t.Run("file", func(t *testing.T) {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		r := Runner{options: &Options{Hosts: "tests/file_input.txt"}, hm: hm}
		require.NoError(t, r.prepareInput())
		got := scanHMap(t, r.hm)
		require.ElementsMatch(t, []string{"one.one.one.one", "example.com"}, got)
	})

	t.Run("stdin", func(t *testing.T) {
		tmp, err := os.CreateTemp("", "dnsx-stdin-test")
		require.NoError(t, err)
		defer func() {
			_ = os.Remove(tmp.Name())
		}()
		_, err = tmp.WriteString("one.one.one.one\nexample.com\n")
		require.NoError(t, err)
		_ = tmp.Close()

		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		r := Runner{options: &Options{Hosts: "-"}, hm: hm, tmpStdinFile: tmp.Name()}
		require.NoError(t, r.prepareInput())
		got := scanHMap(t, r.hm)
		require.ElementsMatch(t, []string{"one.one.one.one", "example.com"}, got)
	})

	t.Run("single inline host", func(t *testing.T) {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		r := Runner{options: &Options{Hosts: "one.one.one.one"}, hm: hm}
		require.NoError(t, r.prepareInput())
		got := scanHMap(t, r.hm)
		require.ElementsMatch(t, []string{"one.one.one.one"}, got)
	})

	t.Run("comma separated", func(t *testing.T) {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		r := Runner{options: &Options{Hosts: "one.one.one.one,example.com,cloudflare.com"}, hm: hm}
		require.NoError(t, r.prepareInput())
		got := scanHMap(t, r.hm)
		require.ElementsMatch(t, []string{"one.one.one.one", "example.com", "cloudflare.com"}, got)
	})

	t.Run("empty returns error", func(t *testing.T) {
		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		r := Runner{options: &Options{}, hm: hm}
		require.Error(t, r.prepareInput())
	})
}

func scanHMap(t *testing.T, hm *hybrid.HybridMap) []string {
	t.Helper()
	var items []string
	hm.Scan(func(k, v []byte) error {
		items = append(items, string(k))
		return nil
	})
	return items
}

func TestRunner_InputWorkerStream(t *testing.T) {
	options := &Options{
		Hosts: "tests/stream_input.txt",
	}
	r := Runner{
		options:    options,
		workerchan: make(chan string),
	}
	inputErr := make(chan error, 1)
	go func() { inputErr <- r.InputWorkerStream() }()
	var got []string
	for c := range r.workerchan {
		got = append(got, c)
	}
	require.NoError(t, <-inputErr)
	baseExpected := []string{"173.0.84.0", "173.0.84.1", "173.0.84.2", "173.0.84.3", "one.one.one.one"}
	fileContent, err := os.ReadFile("tests/AS14421.txt")
	require.Nil(t, err, "could not read the expectedOutputFile file")
	asnIPs := strings.Split(strings.ReplaceAll(string(fileContent), "\r\n", "\n"), "\n")
	if len(got) == len(baseExpected) {
		t.Skip("skipping: ASN API key not configured")
	}
	expected := append(baseExpected, asnIPs...)
	require.ElementsMatch(t, expected, got, "could not match expected output")
}

func TestRunner_InputWorkerStreamWithoutInput(t *testing.T) {
	t.Run("no hosts file and no stdin", func(t *testing.T) {
		// replace stdin with /dev/null to get a deterministic "no input" state
		origStdin := os.Stdin
		devNull, err := os.Open(os.DevNull)
		require.NoError(t, err)
		os.Stdin = devNull
		t.Cleanup(func() {
			os.Stdin = origStdin
			_ = devNull.Close()
		})

		r := Runner{
			options:    &Options{Stream: true},
			workerchan: make(chan string),
		}
		require.Error(t, r.InputWorkerStream())
		requireWorkerChanClosed(t, r.workerchan)
	})

	t.Run("unreadable hosts file", func(t *testing.T) {
		name := filepath.Join(t.TempDir(), "hosts")
		require.NoError(t, os.WriteFile(name, []byte("example.com\n"), 0o600))
		require.NoError(t, os.Chmod(name, 0o000))
		t.Cleanup(func() { _ = os.Chmod(name, 0o600) })
		if f, err := os.Open(name); err == nil {
			_ = f.Close()
			t.Skip("mode 000 is still readable here (root or windows)")
		}

		r := Runner{
			options:    &Options{Stream: true, Hosts: name},
			workerchan: make(chan string),
		}
		require.Error(t, r.InputWorkerStream())
		requireWorkerChanClosed(t, r.workerchan)
	})
}

// requireWorkerChanClosed runs after InputWorkerStream returned, so an open
// channel is already the hang and there is nothing to wait for.
func requireWorkerChanClosed(t *testing.T, workerchan chan string) {
	t.Helper()
	select {
	case _, ok := <-workerchan:
		require.False(t, ok, "workerchan should be closed")
	default:
		t.Fatal("input worker returned without closing workerchan")
	}
}

func TestNewRejectsAutoWildcardAndWildcardDomainTogether(t *testing.T) {
	runner, err := New(&Options{AutoWildcard: true, WildcardDomain: "example.com"})
	require.Nil(t, runner)
	require.EqualError(t, err, "auto-wildcard and wildcard-domain can't be used at the same time")
}

func TestNewRejectsWildcardFilteringInStreamMode(t *testing.T) {
	t.Run("auto wildcard", func(t *testing.T) {
		runner, err := New(&Options{Stream: true, AutoWildcard: true})
		require.Nil(t, runner)
		require.EqualError(t, err, "wildcard not supported in stream mode")
	})

	t.Run("manual wildcard", func(t *testing.T) {
		runner, err := New(&Options{Stream: true, WildcardDomain: "example.com"})
		require.Nil(t, runner)
		require.EqualError(t, err, "wildcard not supported in stream mode")
	})
}

func TestNormalizeAndValidateWildcardDomain(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		normalized, err := normalizeAndValidateWildcardDomain("*.Example.COM.")
		require.NoError(t, err)
		require.Equal(t, "example.com", normalized)
	})

	for _, input := range []string{"*.", "foo bar", "example..com", "sub.*.example.com", "foo*bar.com"} {
		t.Run(input, func(t *testing.T) {
			normalized, err := normalizeAndValidateWildcardDomain(input)
			require.Error(t, err)
			require.Empty(t, normalized)
		})
	}
}

func TestNewRejectsInvalidWildcardDomain(t *testing.T) {
	runner, err := New(&Options{WildcardDomain: "foo bar"})
	require.Nil(t, runner)
	require.EqualError(t, err, "invalid wildcard domain")
}

func TestHasSelectedRecord(t *testing.T) {
	withCNAME := &dnsx.ResponseData{DNSData: &retryabledns.DNSData{CNAME: []string{"target.example.com"}}}
	withA := &dnsx.ResponseData{DNSData: &retryabledns.DNSData{A: []string{"1.2.3.4"}}}
	empty := &dnsx.ResponseData{DNSData: &retryabledns.DNSData{}}

	tests := []struct {
		name     string
		options  *Options
		data     *dnsx.ResponseData
		expected bool
	}{
		{"cname requested and present", &Options{CNAME: true}, withCNAME, true},
		{"cname requested but absent", &Options{CNAME: true}, withA, false},
		{"a requested and present", &Options{A: true}, withA, true},
		{"any of several requested types present", &Options{A: true, CNAME: true}, withA, true},
		{"any record type always matches", &Options{ANY: true}, empty, true},
		{"no requested type present", &Options{CNAME: true, MX: true}, empty, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := Runner{options: tt.options}
			require.Equal(t, tt.expected, r.hasSelectedRecord(tt.data))
		})
	}
}

func TestRunner_jsonRcodeOutputsHostsWithoutSelectedRecord(t *testing.T) {
	resolver, shutdown := startWildcardTestDNSServer(t)
	defer shutdown()

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	outputFile := filepath.Join(tempDir, "output.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte("keep.example.com\nmissing.example.net"), 0644))

	options := &Options{
		Hosts:      hostsFile,
		OutputFile: outputFile,
		Resolvers:  resolver,
		Threads:    2,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
		A:          true,
		JSON:       true,
		OmitRaw:    true,
		RCode:      "nxdomain",
	}
	require.NoError(t, options.configureRcodes())

	runner, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runner.Close()) })
	require.NoError(t, runner.Run())

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	lines := splitOutputLines(string(output))
	require.Len(t, lines, 1)

	var result struct {
		Host       string `json:"host"`
		StatusCode string `json:"status_code"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &result))
	require.Equal(t, "missing.example.net", result.Host)
	require.Equal(t, "NXDOMAIN", result.StatusCode)
}

func TestOutputRecordTypePreservesCaseForDataRecords(t *testing.T) {
	r := &Runner{
		options:    &Options{ResponseOnly: true},
		outputchan: make(chan string, 10),
	}
	// TXT values are opaque, case-sensitive data (SPF, DKIM, verification
	// tokens) and must be printed as-is
	r.outputRecordType("example.com", []string{"v=spf1 include:_spf.Example.COM ~all"}, "TXT", "", nil)
	require.Equal(t, "v=spf1 include:_spf.Example.COM ~all", <-r.outputchan)

	// CAA values can hold URLs and account URIs with a case-sensitive path
	caa := "ca.example.net; accounturi=https://ca.example.net/acct/AbC123"
	r.outputRecordType("example.com", []string{caa}, "CAA", "", nil)
	require.Equal(t, caa, <-r.outputchan)

	// domain-name records keep the existing lowercasing
	r.outputRecordType("Example.COM", []string{"WWW.Example.COM"}, "CNAME", "", nil)
	require.Equal(t, "www.example.com", <-r.outputchan)
}

func TestOutputRecordTypeResponseLineHasNoTrailingSpace(t *testing.T) {
	r := &Runner{
		options:    &Options{Response: true},
		aurora:     aurora.New(aurora.WithColors(false)),
		outputchan: make(chan string, 10),
	}
	r.outputRecordType("example.com", []string{"192.0.2.1"}, "A", "", nil)
	require.Equal(t, "example.com [A] [192.0.2.1]", <-r.outputchan)

	r.outputRecordType("example.com", []string{"192.0.2.1"}, "A", "cloudflare", nil)
	require.Equal(t, "example.com [A] [192.0.2.1] [cloudflare]", <-r.outputchan)

	asn := &dnsx.AsnResponse{AsNumber: "AS13335", AsName: "CLOUDFLARENET", AsCountry: "US"}
	r.outputRecordType("example.com", []string{"192.0.2.1"}, "A", "", asn)
	require.Equal(t, "example.com [A] [192.0.2.1] [AS13335, CLOUDFLARENET, US]", <-r.outputchan)
}

func TestRunner_anyOutputPreservesDataCaseAndLowercasesDomainNames(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		name := r.Question[0].Name
		msg.Answer = append(msg.Answer,
			&dns.TXT{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{"v=spf1 include:_spf.Example.COM ~all"},
			},
			&dns.CAA{
				Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeCAA, Class: dns.ClassINET, Ttl: 60},
				Tag:   "iodef",
				Value: "https://iodef.example.com/Report/AbC",
			},
			&dns.MX{
				Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
				Preference: 10,
				Mx:         "Mail.Example.COM.",
			},
			&dns.NS{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 60},
				Ns:  "NS1.Example.COM.",
			},
		)
		_ = w.WriteMsg(msg)
	})}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	outputFile := filepath.Join(tempDir, "output.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte("example.com"), 0644))

	options := &Options{
		Hosts:        hostsFile,
		OutputFile:   outputFile,
		Resolvers:    packetConn.LocalAddr().String(),
		Threads:      1,
		Retries:      1,
		Timeout:      time.Second,
		Silent:       true,
		NoColor:      true,
		ANY:          true,
		ResponseOnly: true,
	}
	runner, err := New(options)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runner.Close()) })
	require.NoError(t, runner.Run())

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"https://iodef.example.com/Report/AbC",
		"mail.example.com",
		"ns1.example.com",
		"v=spf1 include:_spf.Example.COM ~all",
	}, splitOutputLines(string(output)))
}

func TestRunner_streamResolvesHostPortAndPathInput(t *testing.T) {
	resolver, shutdown := startWildcardTestDNSServer(t)
	defer shutdown()

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	outputFile := filepath.Join(tempDir, "output.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte(strings.Join([]string{
		"example.com:443",
		"example.com/login",
		"keep.example.com:8080/admin",
		"https://mixed.example.com:8443/path",
		"wild1.example.com",
	}, "\n")+"\n"), 0644))

	runner, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: outputFile,
		Resolvers:  resolver,
		Threads:    1,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
		NoColor:    true,
		Stream:     true,
		A:          true,
		Response:   true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runner.Close()) })
	require.NoError(t, runner.Run())

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	require.ElementsMatch(t, []string{
		"example.com [A] [9.9.9.9]",
		"example.com [A] [9.9.9.9]",
		"keep.example.com [A] [1.1.1.1]",
		"mixed.example.com [A] [2.2.2.2]",
		"mixed.example.com [A] [8.8.8.8]",
		"wild1.example.com [A] [2.2.2.2]",
	}, splitOutputLines(string(output)))
}

func TestHandleOutputWritesFileWithoutColorCodes(t *testing.T) {
	outputFile := filepath.Join(t.TempDir(), "output.txt")
	r := &Runner{
		options:    &Options{Response: true, OutputFile: outputFile},
		aurora:     aurora.New(aurora.WithColors(true)),
		outputchan: make(chan string, 1),
	}
	r.outputRecordType("example.com", []string{"192.0.2.1"}, "A", "", nil)
	close(r.outputchan)
	require.NoError(t, r.HandleOutput())

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	require.Equal(t, "example.com [A] [192.0.2.1]\n", string(output))
}

// An interrupt can exit the process without waiting for HandleOutput to return,
// so a printed result must already be in the output file.
func TestHandleOutputWritesEachResultImmediately(t *testing.T) {
	outputFile := filepath.Join(t.TempDir(), "output.txt")
	r := &Runner{
		options:    &Options{OutputFile: outputFile},
		outputchan: make(chan string),
	}
	done := make(chan error, 1)
	go func() { done <- r.HandleOutput() }()

	r.outputchan <- "a.example.com"
	// the channel is unbuffered: this send returns once the first item is handled
	r.outputchan <- "b.example.com"
	output, err := os.ReadFile(outputFile)
	close(r.outputchan)
	require.NoError(t, <-done)
	require.NoError(t, err)
	require.Contains(t, string(output), "a.example.com\n")
}

// Blank lines in the host list, domain list or wordlist used to be queried as
// "" or ".example.com", and the run then warned that a domain failed to resolve.
func TestRunner_prepareInputSkipsBlankLines(t *testing.T) {
	dir := t.TempDir()
	writeLines := func(name, content string) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
		return path
	}
	hosts := writeLines("hosts", "a.example.com\n\n  \nb.example.com\n")
	words := writeLines("words", "www\n\n \t\napi\n")

	tests := []struct {
		name     string
		options  *Options
		expected []string
	}{
		{"hosts file", &Options{Hosts: hosts}, []string{"a.example.com", "b.example.com"}},
		{"inline hosts", &Options{Hosts: "a.example.com,,b.example.com,"}, []string{"a.example.com", "b.example.com"}},
		{"wordlist", &Options{Domains: "example.com", WordList: words}, []string{"www.example.com", "api.example.com"}},
		{"fuzz wordlist", &Options{Hosts: "FUZZ.example.com", WordList: words}, []string{"www.example.com", "api.example.com"}},
		{"domains list", &Options{Domains: ",example.com", WordList: "www"}, []string{"www.example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hm, err := hybrid.New(hybrid.DefaultDiskOptions)
			require.NoError(t, err)
			t.Cleanup(func() { _ = hm.Close() })
			r := Runner{options: tt.options, hm: hm}
			require.NoError(t, r.prepareInput())
			require.ElementsMatch(t, tt.expected, scanHMap(t, r.hm))
		})
	}
}

func TestRunner_InputWorkerStreamSkipsBlankLines(t *testing.T) {
	name := filepath.Join(t.TempDir(), "hosts")
	require.NoError(t, os.WriteFile(name, []byte("a.example.com\n\n  \nb.example.com\n"), 0o600))
	r := Runner{
		options:    &Options{Stream: true, Hosts: name},
		workerchan: make(chan string),
	}
	inputErr := make(chan error, 1)
	go func() { inputErr <- r.InputWorkerStream() }()
	var got []string
	for host := range r.workerchan {
		got = append(got, host)
	}
	require.NoError(t, <-inputErr)
	require.Equal(t, []string{"a.example.com", "b.example.com"}, got)
}

func TestRunner_prepareInput_LiteralFUZZWithoutWordlist(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { _ = hm.Close() })

	r := Runner{
		options: &Options{Hosts: "api-FUZZ.example.com,FUZZ.example.org"},
		hm:      hm,
	}
	require.NoError(t, r.prepareInput())
	require.ElementsMatch(t, []string{"api-FUZZ.example.com", "FUZZ.example.org"}, scanHMap(t, r.hm))
}

func TestRunner_prepareInput_StdinDomainsAndWordlist(t *testing.T) {
	withPipedStdin := func(t *testing.T, content string) {
		t.Helper()
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		origStdin := os.Stdin
		os.Stdin = pr
		t.Cleanup(func() {
			os.Stdin = origStdin
			_ = pr.Close()
		})
		_, err = pw.WriteString(content)
		require.NoError(t, err)
		require.NoError(t, pw.Close())
	}

	tests := []struct {
		name     string
		stdin    string
		options  *Options
		expected []string
	}{
		{
			name:     "domains from stdin with inline wordlist",
			stdin:    "example.com\r\n\r\nexample.org\r\n",
			options:  &Options{Domains: "-", WordList: "www,api"},
			expected: []string{"www.example.com", "api.example.com", "www.example.org", "api.example.org"},
		},
		{
			name:     "wordlist from stdin with multiple domains",
			stdin:    "www\n\napi\n",
			options:  &Options{Domains: "example.com,example.org", WordList: "-"},
			expected: []string{"www.example.com", "api.example.com", "www.example.org", "api.example.org"},
		},
		{
			name:     "wordlist from stdin with FUZZ placeholder",
			stdin:    "www\ndev\n",
			options:  &Options{Domains: "FUZZ.example.com", WordList: "-"},
			expected: []string{"www.example.com", "dev.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withPipedStdin(t, tt.stdin)
			hm, err := hybrid.New(hybrid.DefaultDiskOptions)
			require.NoError(t, err)
			t.Cleanup(func() { _ = hm.Close() })

			r := Runner{options: tt.options, hm: hm}
			require.NoError(t, r.prepareInput())
			require.ElementsMatch(t, tt.expected, scanHMap(t, r.hm))
		})
	}

	t.Run("unused open pipe does not block non-stdin domains and wordlist", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		require.NoError(t, err)
		origStdin := os.Stdin
		os.Stdin = pr
		t.Cleanup(func() {
			os.Stdin = origStdin
			_ = pw.Close()
			_ = pr.Close()
		})

		hm, err := hybrid.New(hybrid.DefaultDiskOptions)
		require.NoError(t, err)
		t.Cleanup(func() { _ = hm.Close() })

		r := Runner{options: &Options{Domains: "example.com", WordList: "www"}, hm: hm}
		done := make(chan error, 1)
		go func() {
			done <- r.prepareInput()
		}()
		select {
		case err := <-done:
			require.NoError(t, err)
			require.ElementsMatch(t, []string{"www.example.com"}, scanHMap(t, r.hm))
		case <-time.After(2 * time.Second):
			t.Fatal("prepareInput blocked on an unused open stdin pipe")
		}
	})
}

// A resolver decides how many records an answer carries, and one line is
// printed for each. The lines stop at the bound, and the run says how many
// records the answer held.
func TestOutputRecordTypeBoundsPrintedRecords(t *testing.T) {
	records := make([]string, 0, 500)
	for i := 0; i < 500; i++ {
		records = append(records, fmt.Sprintf("10.0.%d.%d", i/256, i%256))
	}

	r := &Runner{
		options:    &Options{ResponseOnly: true},
		outputchan: make(chan string, len(records)),
	}
	r.outputRecordType("example.com", records, "A", "", nil)
	close(r.outputchan)

	var printed []string
	for line := range r.outputchan {
		printed = append(printed, line)
	}
	require.Len(t, printed, maxPrintedRecords, "the lines stop at the bound")
	require.Equal(t, records[0], printed[0])
	require.Equal(t, records[maxPrintedRecords-1], printed[len(printed)-1], "the records kept are the ones the answer lists first")
}

// An answer under the bound is printed whole, as it was before.
func TestOutputRecordTypePrintsASmallAnswerWhole(t *testing.T) {
	records := []string{"192.0.2.1", "192.0.2.2"}
	r := &Runner{
		options:    &Options{ResponseOnly: true},
		outputchan: make(chan string, 10),
	}
	r.outputRecordType("example.com", records, "A", "", nil)
	require.Equal(t, "192.0.2.1", <-r.outputchan)
	require.Equal(t, "192.0.2.2", <-r.outputchan)
	require.Empty(t, r.outputchan)
}
