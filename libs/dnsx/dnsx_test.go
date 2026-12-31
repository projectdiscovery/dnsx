package dnsx

import (
	"encoding/json"
	"net"
	"sync/atomic"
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

func TestQuestionTypesForQueryAllRespectsPTR(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var ptrQueries atomic.Int32
	server := &miekgdns.Server{
		PacketConn: packetConn,
		Handler: miekgdns.HandlerFunc(func(w miekgdns.ResponseWriter, r *miekgdns.Msg) {
			msg := new(miekgdns.Msg)
			msg.SetReply(r)
			if len(r.Question) > 0 && r.Question[0].Qtype == miekgdns.TypePTR {
				ptrQueries.Add(1)
				msg.Answer = append(msg.Answer, &miekgdns.PTR{
					Hdr: miekgdns.RR_Header{
						Name:   r.Question[0].Name,
						Rrtype: miekgdns.TypePTR,
						Class:  miekgdns.ClassINET,
						Ttl:    60,
					},
					Ptr: "ptr.example.com.",
				})
			}
			_ = w.WriteMsg(msg)
		}),
	}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})

	withoutPTR, err := New(Options{
		BaseResolvers: []string{"udp:" + packetConn.LocalAddr().String()},
		MaxRetries:    1,
		QuestionTypes: []uint16{miekgdns.TypeA, miekgdns.TypeAAAA},
		QueryAll:      true,
		Timeout:       time.Second,
	})
	require.NoError(t, err)

	require.Empty(t, withoutPTR.QuestionTypesFor("192.0.2.10"))
	require.Empty(t, withoutPTR.QuestionTypesFor("2001:db8::1"))
	require.Equal(t, []uint16{miekgdns.TypeA, miekgdns.TypeAAAA}, withoutPTR.QuestionTypesFor("example.com"))

	data, err := withoutPTR.QueryMultiple("192.0.2.10")
	require.NoError(t, err)
	require.Empty(t, data.PTR)
	require.Zero(t, ptrQueries.Load())

	withPTR, err := New(Options{
		BaseResolvers: []string{"udp:" + packetConn.LocalAddr().String()},
		MaxRetries:    1,
		QuestionTypes: []uint16{miekgdns.TypeA, miekgdns.TypePTR},
		QueryAll:      true,
		Timeout:       time.Second,
	})
	require.NoError(t, err)

	require.Equal(t, []uint16{miekgdns.TypePTR}, withPTR.QuestionTypesFor("192.0.2.10"))
	require.Equal(t, []uint16{miekgdns.TypeA}, withPTR.QuestionTypesFor("example.com"))

	data, err = withPTR.QueryMultiple("192.0.2.10")
	require.NoError(t, err)
	require.Equal(t, []string{"ptr.example.com"}, data.PTR)
	require.Equal(t, int32(1), ptrQueries.Load())
}
