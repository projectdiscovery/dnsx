package runner

import (
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

// An unwritable -o target (for example a mistyped directory) must fail
// before the scan, not when the output worker first tries to write.
func TestPreflightOutputRejectsUnwritableTarget(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir", "out.txt")
	r := &Runner{options: &Options{OutputFile: missing}}
	err := r.preflightOutput()
	require.Error(t, err, "preflight must reject an output file it cannot open")
	require.Contains(t, err.Error(), "output")
}

// A writable -o target passes the preflight.
func TestPreflightOutputAcceptsWritableTarget(t *testing.T) {
	writable := filepath.Join(t.TempDir(), "out.txt")
	r := &Runner{options: &Options{OutputFile: writable}}
	require.NoError(t, r.preflightOutput())
	require.FileExists(t, writable)
}

// A FIFO target is skipped: opening and closing it here would send EOF to
// its reader, and HandleOutput re-opening it would block. Without the skip
// this open would block forever with no reader, so the test hangs on the
// old behavior.
func TestPreflightOutputSkipsFIFO(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("syscall.Mkfifo is unix-only")
	}
	fifo := filepath.Join(t.TempDir(), "out.pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	r := &Runner{options: &Options{OutputFile: fifo}}
	require.NoError(t, r.preflightOutput())
}

// With `-l example.com -o example.com` and no such file, the host is an
// inline value. Creating the output file before input preparation would
// make preProcessArgument read it as an (empty) input file, so the
// preflight must run after prepareInput.
func TestInlineHostSurvivesSameNamedOutputFile(t *testing.T) {
	t.Chdir(t.TempDir())
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hm.Close()) })
	r := &Runner{
		options: &Options{Hosts: "example.com", OutputFile: "example.com", Threads: 1, Retries: 1, Timeout: time.Second},
		hm:      hm,
	}
	require.NoError(t, r.prepareInput())
	require.NoError(t, r.preflightOutput())
	var got []string
	r.hm.Scan(func(k, _ []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.Contains(t, got, "example.com", "the inline host must be used, not the same-named output file")
	_ = os.Remove("example.com")
}
