package main

import (
	"errors"
	"os"
	"os/signal"

	"github.com/projectdiscovery/dnsx/internal/runner"
	"github.com/projectdiscovery/gologger"
)

func main() {
	// Parse the command line flags and read config files
	options := runner.ParseOptions()

	dnsxRunner, err := runner.New(options)
	if err != nil {
		gologger.Fatal().Msgf("Could not create runner: %s\n", err)
	}

	// Setup graceful exits
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt)
	go handleInterrupts(c, dnsxRunner, options, os.Exit)

	runErr := dnsxRunner.Run()
	if runErr == nil {
		if dnsxRunner.Interrupted() {
			saveResume(dnsxRunner, options)
		} else if err := dnsxRunner.RemoveResumeConfig(); err != nil {
			gologger.Error().Msgf("Couldn't remove resume file: %s\n", err)
		}
	}
	closeErr := dnsxRunner.Close()
	if err := errors.Join(runErr, closeErr); err != nil {
		gologger.Fatal().Msgf("dnsx failed: %s\n", err)
	}
	if dnsxRunner.Interrupted() {
		os.Exit(1)
	}
}

// interruptible is the part of the runner the interrupt handler drives.
type interruptible interface {
	Stop()
	SaveResumeConfig() error
	Close() error
}

// handleInterrupts stops dispatch on the first interrupt. A second interrupt
// exits at once, still writing the resume file and closing the runner.
func handleInterrupts(c <-chan os.Signal, r interruptible, options *runner.Options, exit func(int)) {
	<-c
	if options.Stream {
		closeRunner(r)
		exit(1)
		return
	}
	gologger.Info().Msgf("CTRL+C pressed: finishing running lookups (press again to quit now)\n")
	r.Stop()
	<-c
	saveResume(r, options)
	closeRunner(r)
	exit(1)
}

func saveResume(r interruptible, options *runner.Options) {
	if !options.ShouldSaveResume() {
		return
	}
	gologger.Info().Msgf("Creating resume file: %s\n", runner.DefaultResumeFile)
	if err := r.SaveResumeConfig(); err != nil {
		gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
	}
}

func closeRunner(r interruptible) {
	if err := r.Close(); err != nil {
		gologger.Error().Msgf("Could not close runner: %s\n", err)
	}
}
