package runner

import (
	"testing"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

// On resume, hosts at or below the saved index are skipped without being
// queried, but InputWorker counted a request for them anyway, inflating the
// requests counter (and RPS) by every skipped host.
func TestInputWorkerDoesNotCountSkippedResumeHosts(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hm.Close()) })
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		require.NoError(t, hm.Set(host, nil))
	}

	stats, err := clistats.New()
	require.NoError(t, err)
	stats.AddCounter("requests", 0)

	r := &Runner{
		options: &Options{
			ShowStatistics: true,
			resumeCfg:      &ResumeCfg{Index: 1},
		},
		dnsx:       &dnsx.DNSX{Options: &dnsx.Options{QuestionTypes: []uint16{dns.TypeA}}},
		hm:         hm,
		stats:      stats,
		workerchan: make(chan string),
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		r.InputWorker()
	}()

	var dispatched []string
	for host := range r.workerchan {
		dispatched = append(dispatched, host)
	}
	<-done

	require.Len(t, dispatched, 2, "one host below the resume index must be skipped")
	requests, _ := stats.GetCounter("requests")
	require.Equal(t, uint64(2), requests, "skipped hosts must not count as requests")
}

// The progress denominator must exclude hosts skipped by the resume index,
// or the summary stalls below 100% when the scan finishes.
func TestPrepareInputTotalExcludesResumeSkippedHosts(t *testing.T) {
	stats, err := clistats.New()
	require.NoError(t, err)
	t.Cleanup(func() { _ = stats.Stop() })

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hm.Close()) })

	r := &Runner{
		options: &Options{
			Domains:        "a.example.com,b.example.com,c.example.com",
			ShowStatistics: true,
			resumeCfg:      &ResumeCfg{Index: 1},
		},
		dnsx:  &dnsx.DNSX{Options: &dnsx.Options{QuestionTypes: []uint16{dns.TypeA}}},
		hm:    hm,
		stats: stats,
	}
	require.NoError(t, r.prepareInput())
	total, _ := stats.GetCounter("total")
	require.Equal(t, uint64(2), total, "one host below the resume index must not count toward the total")
}
