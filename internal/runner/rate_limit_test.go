package runner

import (
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestRunner_rateLimitCountsEveryQuestionType(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	var received []time.Time
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		received = append(received, time.Now())
		mu.Unlock()
		msg := new(dns.Msg)
		msg.SetReply(r)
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
	require.NoError(t, os.WriteFile(hostsFile, []byte("a.example.com\nb.example.com\n"), 0644))

	runner, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: filepath.Join(tempDir, "output.txt"),
		Resolvers:  packetConn.LocalAddr().String(),
		A:          true,
		AAAA:       true,
		MX:         true,
		TXT:        true,
		RateLimit:  4,
		Threads:    2,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runner.Close()) })
	require.NoError(t, runner.Run())

	mu.Lock()
	defer mu.Unlock()
	// 2 hosts with 4 record types each at 4 requests per second need a second window
	require.Len(t, received, 8)
	require.Greater(t, received[7].Sub(received[0]), 500*time.Millisecond)
}
