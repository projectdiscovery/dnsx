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
	go func() {
		<-c
		if options.Stream {
			if err := dnsxRunner.Close(); err != nil {
				gologger.Error().Msgf("Could not close runner: %s\n", err)
			}
			os.Exit(1)
		}
		gologger.Info().Msgf("CTRL+C pressed: finishing running lookups (press again to quit now)\n")
		dnsxRunner.Stop()
		<-c
		os.Exit(1)
	}()

	runErr := dnsxRunner.Run()
	if runErr == nil {
		if dnsxRunner.Interrupted() {
			if options.ShouldSaveResume() {
				gologger.Info().Msgf("Creating resume file: %s\n", runner.DefaultResumeFile)
				if err := dnsxRunner.SaveResumeConfig(); err != nil {
					gologger.Error().Msgf("Couldn't create resume file: %s\n", err)
				}
			}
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
