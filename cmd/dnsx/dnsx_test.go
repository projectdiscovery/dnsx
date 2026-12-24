package main

import (
	"os"
	"testing"

	"github.com/projectdiscovery/dnsx/internal/runner"
	"github.com/stretchr/testify/require"
)

type fakeRunner struct{ calls []string }

func (f *fakeRunner) Stop()                   { f.calls = append(f.calls, "stop") }
func (f *fakeRunner) SaveResumeConfig() error { f.calls = append(f.calls, "save"); return nil }
func (f *fakeRunner) Close() error            { f.calls = append(f.calls, "close"); return nil }

func runHandler(t *testing.T, options *runner.Options, signals int) (*fakeRunner, int) {
	t.Helper()
	c := make(chan os.Signal, signals)
	for range signals {
		c <- os.Interrupt
	}
	f := &fakeRunner{}
	code := -1
	handleInterrupts(c, f, options, func(n int) { code = n })
	return f, code
}

func TestSecondInterruptSavesResumeAndCloses(t *testing.T) {
	f, code := runHandler(t, &runner.Options{}, 2)
	require.Equal(t, 1, code)
	require.Equal(t, []string{"stop", "save", "close"}, f.calls)
}

func TestStreamInterruptClosesAndExits(t *testing.T) {
	f, code := runHandler(t, &runner.Options{Stream: true}, 1)
	require.Equal(t, 1, code)
	require.Equal(t, []string{"close"}, f.calls)
}
