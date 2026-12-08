package runner

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// An unwritable -o target (for example a mistyped directory) must fail at
// startup, not after the whole scan has run: today the runner resolves
// everything, prints to stdout, and only reports the output error when the
// output worker finishes.
func TestRunnerNewPreflightsOutputFile(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir", "out.txt")
	_, err := New(&Options{
		Hosts: "localhost", OutputFile: missing,
		Threads: 1, Retries: 1, Timeout: time.Second,
	})
	require.Error(t, err, "New must reject an output file it cannot open")
	require.Contains(t, err.Error(), "output")
}

// A writable -o target must still create the runner.
func TestRunnerNewAcceptsWritableOutputFile(t *testing.T) {
	writable := filepath.Join(t.TempDir(), "out.txt")
	r, err := New(&Options{
		Hosts: "localhost", OutputFile: writable,
		Threads: 1, Retries: 1, Timeout: time.Second,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
}
