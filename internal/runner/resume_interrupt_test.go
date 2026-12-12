package runner

import (
	"testing"
	"time"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

func TestStopRecordsOnlyDispatchedHosts(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()
	for _, host := range []string{"a.test", "b.test", "c.test", "d.test"} {
		require.NoError(t, hm.Set(host, nil))
	}

	r := &Runner{
		hm:         hm,
		options:    &Options{resumeCfg: &ResumeCfg{}},
		workerchan: make(chan string),
		stop:       make(chan struct{}),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.InputWorker()
	}()

	require.Equal(t, "a.test", <-r.workerchan)
	require.Equal(t, "b.test", <-r.workerchan)
	// the dispatcher is now blocked offering c.test to a busy worker
	time.Sleep(50 * time.Millisecond)
	r.Stop()
	<-done

	require.True(t, r.Interrupted())
	require.Equal(t, 2, r.options.resumeCfg.currentIndex)
	require.Equal(t, "b.test", r.options.resumeCfg.current)
}
