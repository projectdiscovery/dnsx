//go:build !windows

package runner

import (
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// A FIFO target is skipped: opening and closing it here would send EOF to
// its reader, and HandleOutput re-opening it would block. Without the skip
// this open would block forever with no reader, so the test hangs on the
// old behavior.
func TestPreflightOutputSkipsFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "out.pipe")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	r := &Runner{options: &Options{OutputFile: fifo}}
	require.NoError(t, r.preflightOutput())
}
