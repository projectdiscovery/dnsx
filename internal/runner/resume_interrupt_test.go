package runner

import (
	"os"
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

func TestStopEndsInputPreparation(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()

	r := &Runner{hm: hm, options: &Options{}, stop: make(chan struct{})}
	added, err := r.addHostToHMap("a.test")
	require.NoError(t, err)
	require.True(t, added)

	r.Stop()
	_, err = r.addHostToHMap("b.test")
	require.ErrorIs(t, err, errInterrupted)
}

func TestSaveResumeConfigKeepsFileWhenNothingDispatched(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile(DefaultResumeFile, []byte("resume_from=x.test\nindex=7\n"), 0o644))

	// interrupted while still skipping the hosts a previous run completed
	r := &Runner{options: &Options{resumeCfg: &ResumeCfg{Index: 7, currentIndex: 3, current: "c.test"}}}
	require.NoError(t, r.SaveResumeConfig())
	b, err := os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=7")

	// stopped while offering the first host after the skip
	r.options.resumeCfg.currentIndex = 7
	r.options.resumeCfg.current = "g.test"
	require.NoError(t, r.SaveResumeConfig())
	b, err = os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "resume_from=x.test")

	r.options.resumeCfg.currentIndex = 9
	r.options.resumeCfg.current = "i.test"
	require.NoError(t, r.SaveResumeConfig())
	b, err = os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=9")
}

func TestSaveResumeConfigOverwritesStaleFileOnFreshRun(t *testing.T) {
	t.Chdir(t.TempDir())
	// left behind by an earlier, unrelated scan
	require.NoError(t, os.WriteFile(DefaultResumeFile, []byte("resume_from=old.test\nindex=7\n"), 0o644))

	// a new scan without -resume, interrupted before its first dispatch
	r := &Runner{options: &Options{resumeCfg: &ResumeCfg{}}}
	require.NoError(t, r.SaveResumeConfig())

	b, err := os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.NotContains(t, string(b), "index=7", "a later -resume would skip 7 hosts of the new scan")
	require.Contains(t, string(b), "index=0")
}

func TestSaveResumeConfigStepsBackToUnfinishedHosts(t *testing.T) {
	t.Chdir(t.TempDir())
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

	// three workers take a, b and c; a finishes, b and c are still running
	for _, host := range []string{"a.test", "b.test", "c.test"} {
		require.Equal(t, host, <-r.workerchan)
	}
	r.releaseHost("a.test")
	time.Sleep(50 * time.Millisecond)

	// second interrupt: saved while the dispatcher runs and b, c are in flight
	require.NoError(t, r.SaveResumeConfig())
	b, err := os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=1", "b.test and c.test must be looked up again")
	require.Contains(t, string(b), "resume_from=b.test")

	// clean stop: every running lookup finished, the exact index is kept
	r.Stop()
	<-done
	r.releaseHost("b.test")
	r.releaseHost("c.test")
	require.NoError(t, r.SaveResumeConfig())
	b, err = os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=3")
}

func TestSaveResumeConfigWildcardDomainKeepsLoadedPositionUntilRunEnds(t *testing.T) {
	t.Chdir(t.TempDir())
	// all three dispatched hosts finished, but -wd prints nothing until the filter ran
	r := &Runner{options: &Options{
		WildcardDomain: "example.test",
		resumeCfg:      &ResumeCfg{currentIndex: 3, current: "c.test"},
	}}
	require.NoError(t, r.SaveResumeConfig())
	b, err := os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=0", "a.test to c.test were never printed")

	r.runDone.Store(true)
	require.NoError(t, r.SaveResumeConfig())
	b, err = os.ReadFile(DefaultResumeFile)
	require.NoError(t, err)
	require.Contains(t, string(b), "index=3")
}

func TestRemoveResumeConfigOnlyAfterResumedScan(t *testing.T) {
	t.Chdir(t.TempDir())
	require.NoError(t, os.WriteFile(DefaultResumeFile, []byte("resume_from=x.test\nindex=7\n"), 0o644))

	r := &Runner{options: &Options{}}
	require.NoError(t, r.RemoveResumeConfig())
	require.FileExists(t, DefaultResumeFile, "a fresh scan keeps the file")

	r.options.Resume = true
	require.NoError(t, r.RemoveResumeConfig())
	require.NoFileExists(t, DefaultResumeFile, "a finished resumed scan removes it")
	require.NoError(t, r.RemoveResumeConfig())
}
