package runner

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/ratelimit"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/stretchr/testify/require"
)

// probeServer answers every A query with 10.0.0.1, except that the random probe
// names (their first label has 20 characters) get the response codes in rcodes
// first, one code per name. It returns its address.
func probeServer(t *testing.T, rcodes ...int) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	codes := make(map[string]int)
	server := &dns.Server{PacketConn: conn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(req)
		question := req.Question[0]
		name := strings.ToLower(question.Name)

		mu.Lock()
		code, seen := codes[name]
		if !seen && strings.Index(name, ".") == 20 {
			if len(rcodes) > 0 {
				code, rcodes = rcodes[0], rcodes[1:]
			}
			codes[name] = code
		}
		mu.Unlock()

		response.Rcode = code
		if code == dns.RcodeSuccess && question.Qtype == dns.TypeA {
			response.Answer = append(response.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
				A:   net.IPv4(10, 0, 0, 1),
			})
		}
		_ = w.WriteMsg(response)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = conn.Close() })
	return conn.LocalAddr().String()
}

// A failed probe must not be cached as "not a wildcard" for the hosts that follow.
func TestWildcardProbeFailureIsNotCached(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented} {
		client, err := dnsx.New(dnsx.Options{
			BaseResolvers: []string{probeServer(t, rcode)},
			MaxRetries:    1,
			QuestionTypes: []uint16{dns.TypeA},
		})
		require.NoError(t, err)
		limiter := ratelimit.New(context.Background(), 1000, time.Second)
		t.Cleanup(limiter.Stop)
		resolver, _, _, _, domains, _, err := newWildcardResolvers(client, limiter, nil)
		require.NoError(t, err)
		domains.Append("example.test")

		// the probe for the first host may fail
		resolver.LookupHost("first.example.test", []string{"10.0.0.1"})
		isWildcard, _ := resolver.LookupHost("second.example.test", []string{"10.0.0.1"})
		require.True(t, isWildcard, "response code %s", dns.RcodeToString[rcode])
	}
}

// A name that doesn't exist is an answer, not a failure.
func TestWildcardProbeMissingName(t *testing.T) {
	client, err := dnsx.New(dnsx.Options{
		BaseResolvers: []string{probeServer(t, dns.RcodeNameError)},
		MaxRetries:    1,
		QuestionTypes: []uint16{dns.TypeA},
	})
	require.NoError(t, err)
	limiter := ratelimit.New(context.Background(), 1000, time.Second)
	t.Cleanup(limiter.Stop)
	_, _, adapter, _, _, _, err := newWildcardResolvers(client, limiter, nil)
	require.NoError(t, err)

	answers, err := adapter.lookup("cv9k2m8d0s4c73a1b2g0.example.test")
	require.NoError(t, err)
	require.Empty(t, answers)
}

func TestEnsureWildcardRootConcurrentNoDuplicates(t *testing.T) {
	r := &Runner{
		wildcardDomains:   sliceutil.NewSyncSlice[string](),
		wildcardDomainSet: mapsutil.NewSyncLockMap[string, struct{}](),
	}
	const workers = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			r.ensureWildcardRoot("example.test")
		}()
	}
	close(start)
	wg.Wait()
	require.Equal(t, 1, r.wildcardDomains.Len())
}
