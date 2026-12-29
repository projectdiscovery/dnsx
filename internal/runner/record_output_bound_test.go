package runner

import (
	"fmt"
	"net"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startRecordResolver answers one name with the given records.
func startRecordResolver(t *testing.T, answers map[uint16][]dns.RR) string {
	t.Helper()
	var (
		listener   net.Listener
		packetConn net.PacketConn
		resolver   string
		err        error
	)
	for i := 0; i < 10; i++ {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		resolver = listener.Addr().String()
		packetConn, err = net.ListenPacket("udp", resolver)
		if err == nil {
			break
		}
		_ = listener.Close()
	}
	require.NoError(t, err)

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 {
			msg.Answer = answers[r.Question[0].Qtype]
		}
		if len(msg.Answer) > 0 {
			msg.Truncated = true
			if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
				// the client comes back over tcp where the answer fits
				msg.Answer = nil
			} else {
				msg.Truncated = false
			}
		}
		_ = w.WriteMsg(msg)
	})
	for _, server := range []*dns.Server{
		{Listener: listener, Handler: handler},
		{PacketConn: packetConn, Handler: handler},
	} {
		go func() {
			_ = server.ActivateAndServe()
		}()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return resolver
}

// -any merges the record types for display, and each type keeps its own
// allowance: one type cannot spend another's.
func TestRunner_anyKeepsAPerTypeAllowance(t *testing.T) {
	var a, txt []dns.RR
	for i := 0; i < 60; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(10, 0, byte(i>>8), byte(i&0xff)).To4(),
		})
		txt = append(txt, &dns.TXT{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{fmt.Sprintf("value-%02d", i)},
		})
	}
	everything := append(append([]dns.RR{}, a...), txt...)
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeA: a, dns.TypeTXT: txt, dns.TypeANY: everything})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{ANY: true, ResponseOnly: true, Retries: 1})
	require.Len(t, lines, len(a)+len(txt), "each type keeps its own allowance under -any")
}

// One type past the bound stops at it, and the other types are unaffected.
func TestRunner_oneTypePastTheBoundDoesNotSpendAnothers(t *testing.T) {
	var a, txt []dns.RR
	for i := 0; i < 300; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(10, 0, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	for i := 0; i < 5; i++ {
		txt = append(txt, &dns.TXT{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{fmt.Sprintf("value-%02d", i)},
		})
	}
	everything := append(append([]dns.RR{}, a...), txt...)
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeA: a, dns.TypeTXT: txt, dns.TypeANY: everything})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{ANY: true, ResponseOnly: true, Retries: 1})
	require.Len(t, lines, maxPrintedRecords+len(txt), "the bounded type stops at the bound and the other still prints whole")
}

// The notice describes printed output. Without -resp or -resp-only one line is
// printed for the host, so nothing was left out and the notice would describe
// output that never happened.
func TestRunner_truncationNoticeOnlyWhenValuesArePrinted(t *testing.T) {
	require.Empty(t, truncationNotice("many.example.com", "A", 4000, maxPrintedRecords, false),
		"no notice when the values are not printed")
	require.Equal(t, "many.example.com: A answer lists 4000 values, showing the first 100",
		truncationNotice("many.example.com", "A", 4000, 100, true), "the notice carries the listed and printed counts")
	require.Empty(t, truncationNotice("many.example.com", "A", maxPrintedRecords, maxPrintedRecords, true),
		"no notice when nothing was left out")
}

// The domain-only output prints one line for a host whose answer is far past the
// bound, and says nothing about a bound it did not apply.
func TestRunner_domainOnlyOutputDoesNotAnnounceTheBound(t *testing.T) {
	var a []dns.RR
	for i := 0; i < 300; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(10, 0, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeA: a})

	lines, stderr, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{A: true, Retries: 1})
	require.Len(t, lines, 1, "one line is printed for the host")
	require.NotContains(t, stderr, "showing the first", "no bound is announced for output that has no values")
}

// -a -any prints the type under its own label and again under ANY. The bound is
// per type for the host, so the two paths share it: the host prints the bound
// once, not twice.
func TestRunner_explicitAndAnyShareTheAllowance(t *testing.T) {
	var a []dns.RR
	for i := 0; i < 300; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(10, 0, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeA: a, dns.TypeANY: a})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{A: true, ANY: true, ResponseOnly: true, Retries: 1})
	require.Len(t, lines, maxPrintedRecords, "the type prints its allowance once for the host")
}

// A host whose answer fits the bound is printed whole, so the -any merge does
// not announce a truncation when it prints the same values again under ANY.
func TestRunner_noNoticeWhenTheAnswerFitsTheBound(t *testing.T) {
	var a []dns.RR
	for i := 0; i < 60; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(10, 0, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeA: a, dns.TypeANY: a})

	lines, stderr, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{A: true, ANY: true, ResponseOnly: true, Retries: 1})
	require.Len(t, lines, 60, "every value of the answer is printed once")
	require.NotContains(t, stderr, "showing the first", "no truncation is announced for an answer that fits")
}

// A type asked for by name keeps its own label when -any is also given: the
// value is printed under TXT, and the ANY merge does not print it again.
func TestRunner_explicitTypeKeepsItsLabelWithAny(t *testing.T) {
	txt := []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{"value-01"},
	}}
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeTXT: txt, dns.TypeANY: txt})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{TXT: true, ANY: true, Response: true, Retries: 1})
	require.Len(t, lines, 1, "the value is printed once: %v", lines)
	require.Contains(t, lines[0], "[TXT]", "the type asked for by name keeps its label")
}

// A SOA record prints two values, its NS and its Mbox, and repeated records are
// deduped before the values are counted, so the value count alone does not say
// how many records the answer carried. The notice names both.
func TestRunner_soaNoticeNamesTheRecordCount(t *testing.T) {
	var soa []dns.RR
	for i := 0; i < 300; i++ {
		soa = append(soa, &dns.SOA{
			Hdr:  dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
			Ns:   fmt.Sprintf("ns%03d.example.com.", i%150),
			Mbox: "hostmaster.example.com.",
		})
	}
	resolver := startRecordResolver(t, map[uint16][]dns.RR{dns.TypeSOA: soa})

	lines, stderr, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{SOA: true, ResponseOnly: true, Retries: 1})
	require.Len(t, lines, maxPrintedRecords, "the values stop at the bound")
	require.Contains(t, stderr, "SOA answer lists 300 records (151 values), showing the first 100 values",
		"the notice carries the record count and the value count")
}
