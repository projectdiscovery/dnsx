package runner

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/logrusorgru/aurora/v4"
	"github.com/miekg/dns"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/clistats"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/goconfig"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/mapcidr/asn"
	"github.com/projectdiscovery/ratelimit"
	"github.com/projectdiscovery/retryabledns"
	"github.com/projectdiscovery/utils/dns/wildcard"
	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	"github.com/valyala/fasttemplate"
)

// Runner is a client for running the enumeration process.
type Runner struct {
	options              *Options
	dnsx                 *dnsx.DNSX
	wgoutputworker       *sync.WaitGroup
	wgresolveworkers     *sync.WaitGroup
	wgwildcardworker     *sync.WaitGroup
	workerchan           chan string
	outputchan           chan string
	inputErr             chan error
	outputErr            chan error
	wildcardworkerchan   chan wildcardJob
	wildcardAResolver    *wildcard.Resolver
	wildcardAAAAResolver *wildcard.Resolver
	wildcardAAdapter     *wildcardLookupAdapter
	wildcardAAAAAdapter  *wildcardLookupAdapter
	wildcardDomains      *sliceutil.SyncSlice[string]
	wildcardDomainSet    *mapsutil.SyncLockMap[string, struct{}]
	wildcards            *mapsutil.SyncLockMap[string, struct{}]
	limiter              *ratelimit.Limiter
	stop                 chan struct{}
	stopOnce             sync.Once
	resumeMu             sync.Mutex
	inflight             map[string]int
	runDone              atomic.Bool
	limiterMu            sync.Mutex
	hm                   *hybrid.HybridMap
	stats                clistats.StatisticsClient
	tmpStdinFile         string
	droppedDomains       atomic.Int64
	workerErrOnce        sync.Once
	workerErr            error
	aurora               *aurora.Aurora
	asnClient            *asnmap.Client
	asnClientOnce        sync.Once
	asnClientErr         error
	asnLookupErrOnce     sync.Once
	asnSetupErrOnce      sync.Once
	outputTemplate       *fasttemplate.Template
}

type wildcardJob struct {
	host string
	root string
}

type inputLine struct {
	value string
	err   error
}

func New(options *Options) (*Runner, error) {
	normalizedWildcardDomain, err := normalizeAndValidateWildcardDomain(options.WildcardDomain)
	if err != nil {
		return nil, errors.New("invalid wildcard domain")
	}
	options.WildcardDomain = normalizedWildcardDomain
	if options.AutoWildcard && options.WildcardDomain != "" {
		return nil, errors.New("auto-wildcard and wildcard-domain can't be used at the same time")
	}
	if options.Stream && options.hasWildcardFiltering() {
		return nil, errors.New("wildcard not supported in stream mode")
	}
	if options.ResponseTypeFilter != "" {
		options.responseTypeFilterMap, err = parseResponseTypeFilter(options.ResponseTypeFilter)
		if err != nil {
			return nil, err
		}
	} else {
		options.responseTypeFilterMap = nil
	}

	retryabledns.CheckInternalIPs = true

	dnsxOptions := dnsx.DefaultOptions
	dnsxOptions.MaxRetries = options.Retries
	dnsxOptions.TraceMaxRecursion = options.TraceMaxRecursion
	dnsxOptions.Hostsfile = options.HostsFile
	dnsxOptions.OutputCDN = options.OutputCDN
	dnsxOptions.Proxy = options.Proxy
	dnsxOptions.Timeout = options.Timeout
	if options.Resolvers != "" {
		dnsxOptions.BaseResolvers = []string{}
		// If it's a file load resolvers from it
		if fileutil.FileExists(options.Resolvers) {
			rs, err := linesInFile(options.Resolvers)
			if err != nil {
				gologger.Fatal().Msgf("%s\n", err)
			}
			for _, rr := range rs {
				if resolver := prepareResolver(rr); resolver != "" {
					dnsxOptions.BaseResolvers = append(dnsxOptions.BaseResolvers, resolver)
				}
			}
		} else {
			// otherwise gets comma separated ones
			for _, rr := range strings.Split(options.Resolvers, ",") {
				if resolver := prepareResolver(rr); resolver != "" {
					dnsxOptions.BaseResolvers = append(dnsxOptions.BaseResolvers, resolver)
				}
			}
		}
	}

	var questionTypes []uint16
	// Query CNAME before address types (A / AAAA) so that for dangling CNAMEs,
	// the address query (which follows the chain) retains the authoritative NXDOMAIN
	// status rather than being overwritten by the intermediate CNAME query (#1092).
	if options.CNAME {
		questionTypes = append(questionTypes, dns.TypeCNAME)
	}
	if options.A {
		questionTypes = append(questionTypes, dns.TypeA)
	}
	if options.AAAA {
		questionTypes = append(questionTypes, dns.TypeAAAA)
	}
	if options.PTR {
		questionTypes = append(questionTypes, dns.TypePTR)
	}
	if options.SOA {
		questionTypes = append(questionTypes, dns.TypeSOA)
	}
	if options.ANY {
		questionTypes = append(questionTypes, dns.TypeANY)
	}
	if options.TXT {
		questionTypes = append(questionTypes, dns.TypeTXT)
	}
	if options.SRV {
		questionTypes = append(questionTypes, dns.TypeSRV)
	}
	if options.MX {
		questionTypes = append(questionTypes, dns.TypeMX)
	}
	if options.NS {
		questionTypes = append(questionTypes, dns.TypeNS)
	}
	if options.CAA {
		questionTypes = append(questionTypes, dns.TypeCAA)
	}

	options.explicitRecordTypes = len(questionTypes) > 0

	// If no option is specified or manual wildcard filtering has been requested, use query type A.
	// Auto wildcard mode uses internal address probes and preserves the selected record types.
	if len(questionTypes) == 0 || (options.WildcardDomain != "" && !options.A) {
		options.A = true
		questionTypes = append(questionTypes, dns.TypeA)
	}
	dnsxOptions.QuestionTypes = questionTypes
	dnsxOptions.QueryAll = options.QueryAll

	dnsX, err := dnsx.New(dnsxOptions)
	if err != nil {
		return nil, err
	}

	limiter := ratelimit.NewUnlimited(context.Background())
	if options.RateLimit > 0 {
		limiter = ratelimit.New(context.Background(), uint(options.RateLimit), time.Second)
	}

	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	if err != nil {
		return nil, err
	}

	var stats clistats.StatisticsClient
	if options.ShowStatistics {
		stats, err = clistats.New()
		if err != nil {
			return nil, err
		}
	}

	if os.Getenv("NO_COLOR") == "true" {
		options.NoColor = true
	}

	var wildcardAResolver *wildcard.Resolver
	var wildcardAAAAResolver *wildcard.Resolver
	var wildcardAAdapter *wildcardLookupAdapter
	var wildcardAAAAAdapter *wildcardLookupAdapter
	wildcardDomains := sliceutil.NewSyncSlice[string]()
	wildcardDomainSet := mapsutil.NewSyncLockMap[string, struct{}]()
	if options.hasWildcardFiltering() {
		wildcardAResolver, wildcardAAAAResolver, wildcardAAdapter, wildcardAAAAAdapter, wildcardDomains, wildcardDomainSet, err = newWildcardResolvers(dnsX, limiter, func() {
			if stats != nil {
				stats.IncrementCounter("requests", 1)
				stats.IncrementCounter("total", 1)
			}
		})
		if err != nil {
			return nil, err
		}
	}

	r := Runner{
		options:              options,
		dnsx:                 dnsX,
		wgoutputworker:       &sync.WaitGroup{},
		wgresolveworkers:     &sync.WaitGroup{},
		wgwildcardworker:     &sync.WaitGroup{},
		workerchan:           make(chan string),
		wildcardworkerchan:   make(chan wildcardJob),
		wildcardAResolver:    wildcardAResolver,
		wildcardAAAAResolver: wildcardAAAAResolver,
		wildcardAAdapter:     wildcardAAdapter,
		wildcardAAAAAdapter:  wildcardAAAAAdapter,
		wildcardDomains:      wildcardDomains,
		wildcardDomainSet:    wildcardDomainSet,
		wildcards:            mapsutil.NewSyncLockMap[string, struct{}](),
		limiter:              limiter,
		stop:                 make(chan struct{}),
		hm:                   hm,
		stats:                stats,
		aurora:               aurora.New(aurora.WithColors(!options.NoColor)),
	}

	if options.OutputTemplate != "" {
		tmpl, err := fasttemplate.NewTemplate(options.OutputTemplate, "{{", "}}")
		if err != nil {
			return nil, fmt.Errorf("could not parse output template: %w", err)
		}
		r.outputTemplate = tmpl
	}

	return &r, nil
}

func (r *Runner) InputWorkerStream() (err error) {
	defer close(r.workerchan)

	var sc *bufio.Scanner
	// attempt to load list from file
	if fileutil.FileExists(r.options.Hosts) {
		var f *os.File
		f, err = os.Open(r.options.Hosts)
		if err != nil {
			return fmt.Errorf("open hosts file %s: %w", r.options.Hosts, err)
		}
		defer func() { err = errors.Join(err, f.Close()) }()
		sc = bufio.NewScanner(f)
	} else if fileutil.HasStdin() {
		sc = bufio.NewScanner(os.Stdin)
	} else {
		return errors.New("no input provided in stream mode, pipe hosts to stdin")
	}

	for sc.Scan() {
		item := strings.TrimSpace(sc.Text())
		switch {
		case item == "":
			continue
		case iputil.IsCIDR(item):
			hostsC, err := r.iterCIDR(item)
			if err != nil {
				gologger.Warning().Msgf("Could not expand CIDR '%s': %s\n", item, err)
				continue
			}
			for host := range hostsC {
				r.workerchan <- host
			}
		case asn.IsASN(item):
			hostsC, err := r.iterASN(item)
			if err != nil {
				gologger.Warning().Msgf("Could not expand ASN '%s': %s\n", item, err)
				continue
			}
			for host := range hostsC {
				r.workerchan <- host
			}
		default:
			r.workerchan <- item
		}
	}
	return sc.Err()
}

func (r *Runner) InputWorker() {
	r.hm.Scan(func(k, _ []byte) error {
		// a non-nil return ends the scan, so a stop does not walk the rest of
		// a large host map before the checkpoint is saved
		if r.stopped() {
			return errInterrupted
		}
		item := string(k)
		cfg := r.options.resumeCfg
		if cfg != nil {
			r.resumeMu.Lock()
			skip := cfg.currentIndex < cfg.Index
			if skip {
				cfg.current = item
				cfg.currentIndex++
			}
			r.resumeMu.Unlock()
			if skip {
				return nil
			}
			r.trackHost(item, cfg)
		}
		// count the host only once a worker has taken it, so an interrupted
		// scan never records a host that was not looked up
		select {
		case r.workerchan <- item:
			// hosts skipped by a resume or stop are never queried, so they
			// are not counted as requests
			if r.options.ShowStatistics {
				r.stats.IncrementCounter("requests", len(r.dnsx.Options.QuestionTypes))
			}
			if cfg != nil {
				r.resumeMu.Lock()
				cfg.current = item
				cfg.currentIndex++
				r.resumeMu.Unlock()
			}
		case <-r.stop:
			r.releaseHost(item)
			return errInterrupted
		}
		return nil
	})
	close(r.workerchan)
}

// errInterrupted ends input preparation or dispatch after Stop.
var errInterrupted = errors.New("interrupted")

func (r *Runner) prepareInput() (retErr error) {
	// Cancel input producers on every return. An early error leaves their
	// channel undrained, and they must observe cancellation instead of blocking
	// forever on send. A fully consumed input finishes before this runs.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var (
		dataDomains chan inputLine
		sc          chan inputLine
		err         error
	)

	// copy stdin to a temporary file, but only when an argument reads it
	// -- avoids blocking forever on an empty pipe
	readsStdin := func(arg string) bool {
		return argumentHasStdin(arg) && !fileutil.FileExists(arg)
	}
	hasStdin := fileutil.HasStdin() && (r.options.Hosts == "" && r.options.Domains == "" ||
		readsStdin(r.options.Hosts) || readsStdin(r.options.Domains) || readsStdin(r.options.WordList))
	if hasStdin {
		tmpStdinFile, err := fileutil.GetTempFileName()
		if err != nil {
			return err
		}
		r.tmpStdinFile = tmpStdinFile

		stdinFile, err := os.Create(r.tmpStdinFile)
		if err != nil {
			return err
		}
		defer func() {
			retErr = errors.Join(retErr, os.Remove(r.tmpStdinFile))
		}()
		// copy in the background so an interrupt does not wait for stdin to
		// reach EOF; the copy is abandoned and the process exits afterwards
		copyDone := make(chan error, 1)
		go func() {
			_, err := io.Copy(stdinFile, os.Stdin)
			copyDone <- err
		}()
		select {
		case copyErr := <-copyDone:
			if err := errors.Join(copyErr, stdinFile.Close()); err != nil {
				return err
			}
		case <-r.stop:
			return errInterrupted
		}
	}

	if r.options.Domains != "" {
		dataDomains, err = r.preProcessArgument(ctx, r.options.Domains)
		if err != nil {
			return err
		}
		sc = dataDomains
	}

	if sc == nil {
		hostArg := r.options.Hosts
		if hostArg == "" && hasStdin {
			hostArg = stdinMarker
		}
		sc, err = r.preProcessArgument(ctx, hostArg)
		if err != nil {
			return err
		}
	}

	numHosts := 0
	for line := range sc {
		if line.err != nil {
			return line.err
		}
		item := normalize(line.value)
		switch {
		case r.options.WordList != "" && strings.Contains(item, "FUZZ"):
			fuzz, err := r.preProcessArgument(ctx, r.options.WordList)
			if err != nil {
				return err
			}
			// stream the expansion straight into the hybrid map instead of
			// materializing the whole product in memory
			for word := range fuzz {
				if word.err != nil {
					return word.err
				}
				subdomain := strings.ReplaceAll(item, "FUZZ", word.value)
				added, err := r.addHostToHMap(subdomain)
				if err != nil {
					return err
				}
				if added {
					numHosts++
				}
			}
		case r.options.WordList != "":
			// prepare wordlist
			prefixes, err := r.preProcessArgument(ctx, r.options.WordList)
			if err != nil {
				return err
			}
			// addHostToHMap converts the whole name
			domain := bareHost(item)
			// domains Cartesian product with wordlist, streamed into the
			// hybrid map to keep memory bounded on large wordlists
			for prefix := range prefixes {
				if prefix.err != nil {
					return prefix.err
				}
				subdomain := strings.TrimSpace(prefix.value) + "." + domain
				added, err := r.addHostToHMap(subdomain)
				if err != nil {
					return err
				}
				if added {
					numHosts++
				}
			}
		case iputil.IsCIDR(item):
			hostC, err := r.iterCIDR(item)
			if err != nil {
				return err
			}
			count, err := r.addHostsToHMapFromChan(hostC)
			if err != nil {
				return err
			}
			numHosts += count
		case asn.IsASN(item):
			hostC, err := r.iterASN(item)
			if err != nil {
				return err
			}
			count, err := r.addHostsToHMapFromChan(hostC)
			if err != nil {
				return err
			}
			numHosts += count
		default:
			added, err := r.addHostToHMap(item)
			if err != nil {
				return err
			}
			if added {
				numHosts++
			}
		}
	}
	if r.options.ShowStatistics {
		r.stats.AddStatic("hosts", numHosts)
		r.stats.AddStatic("startedAt", time.Now())
		r.stats.AddCounter("requests", 0)
		// Mirror InputWorker: hosts at or below the resume index are never
		// dispatched, so they are not part of the remaining query budget.
		totalHosts := numHosts
		if r.options.resumeCfg != nil && r.options.resumeCfg.Index > 0 {
			if r.options.resumeCfg.Index < numHosts {
				totalHosts = numHosts - r.options.resumeCfg.Index
			} else {
				totalHosts = 0
			}
		}
		r.stats.AddCounter("total", uint64(totalHosts*len(r.dnsx.Options.QuestionTypes)))
		r.stats.AddDynamic("summary", makePrintCallback())
		if err := r.stats.Start(); err != nil {
			return err
		}
		r.stats.GetStatResponse(time.Second*5, func(s string, err error) error {
			if err != nil && r.options.Verbose {
				gologger.Error().Msgf("Could not read statistics: %s\n", err)
			}
			return nil
		})
	}
	return nil
}

// maxHostsLimit is the opt-in per-input expansion cap. Zero or a negative
// value means no limit.
func (options *Options) maxHostsLimit() int {
	if options.MaxHosts <= 0 {
		return -1
	}
	return options.MaxHosts
}

func addressCount(cidr string) (uint64, bool, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return 0, false, err
	}
	ones, bits := ipnet.Mask.Size()
	if bits == 0 {
		return 0, false, fmt.Errorf("invalid CIDR %s", cidr)
	}
	hostBits := bits - ones
	// Shifting by 63 or more overflows uint64. Those ranges are always over the cap.
	if hostBits >= 63 {
		return 0, true, nil
	}
	return 1 << uint(hostBits), false, nil
}

func (r *Runner) cidrWithinLimit(cidr string) error {
	limit := r.options.maxHostsLimit()
	if limit < 0 {
		return nil
	}
	count, tooLarge, err := addressCount(cidr)
	if err != nil {
		return err
	}
	if tooLarge || count > uint64(limit) {
		return fmt.Errorf("%s expands past the -max-hosts limit of %d (raise or drop -max-hosts)", cidr, limit)
	}
	return nil
}

func (r *Runner) asnWithinLimit(asnName string, cidrs []*net.IPNet) error {
	limit := r.options.maxHostsLimit()
	if limit < 0 {
		return nil
	}
	var total uint64
	max := uint64(limit)
	for _, cidr := range cidrs {
		count, tooLarge, err := addressCount(cidr.String())
		if err != nil {
			return err
		}
		if tooLarge || count > max || total > max-count {
			return fmt.Errorf("%s expands past the -max-hosts limit of %d (raise or drop -max-hosts)", asnName, limit)
		}
		total += count
	}
	return nil
}

func (r *Runner) iterCIDR(cidr string) (chan string, error) {
	if err := r.cidrWithinLimit(cidr); err != nil {
		return nil, err
	}
	return mapcidr.IPAddressesAsStream(cidr)
}

func (r *Runner) iterASN(value string) (chan string, error) {
	data, err := r.lookupASN(value)
	if err != nil {
		return nil, err
	}
	cidrs, err := asnmap.GetCIDR(data)
	if err != nil {
		return nil, err
	}
	ipv4 := make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		if mapcidr.IsIPv4(cidr.IP) {
			ipv4 = append(ipv4, cidr)
		}
	}
	if err := r.asnWithinLimit(value, ipv4); err != nil {
		return nil, err
	}
	return streamIPNets(ipv4), nil
}

func streamIPNets(cidrs []*net.IPNet) chan string {
	out := make(chan string)
	go func() {
		defer close(out)
		for _, cidr := range cidrs {
			ips, err := mapcidr.IPAddressesAsStream(cidr.String())
			if err != nil {
				continue
			}
			for ip := range ips {
				out <- ip
			}
		}
	}()
	return out
}

// addHostToHMap inserts a single host into the hybrid map, deduplicating, and
// reports whether it was newly added (used to count the exact number of targets).
func (r *Runner) addHostToHMap(host string) (bool, error) {
	if r.stopped() {
		return false, errInterrupted
	}
	// inputs that resolve to the same host (host:80, host:443, host/path,
	// https://host/a) must count and be queried once, so dedupe on that host
	host = inputHost(host)
	if _, ok := r.hm.Get(host); ok {
		return false, nil
	}
	if err := r.hm.Set(host, nil); err != nil {
		return false, fmt.Errorf("store host %s: %w", host, err)
	}
	return true, nil
}

func (r *Runner) addHostsToHMapFromChan(hosts chan string) (numHosts int, err error) {
	for host := range hosts {
		added, err := r.addHostToHMap(host)
		if err != nil {
			return numHosts, err
		}
		if added {
			numHosts++
		}
	}
	return numHosts, nil
}

// inputLineOptions drop blank lines, which are not hosts, domains or words.
var inputLineOptions = []fileutil.LineOption{fileutil.WithTrimSpace(), fileutil.WithSkipEmpty()}

func (r *Runner) preProcessArgument(ctx context.Context, arg string) (chan inputLine, error) {
	switch {
	case fileutil.FileExists(arg):
		return linesIterToChan(ctx, fileutil.Lines(arg, inputLineOptions...)), nil
	case argumentHasStdin(arg):
		return linesIterToChan(ctx, fileutil.Lines(r.tmpStdinFile, inputLineOptions...)), nil
	case arg != "":
		data := strings.ReplaceAll(arg, Comma, NewLine)
		return linesIterToChan(ctx, fileutil.LinesReader(strings.NewReader(data), inputLineOptions...)), nil
	default:
		return nil, errors.New("empty argument")
	}
}

func linesIterToChan(ctx context.Context, it iter.Seq2[string, error]) chan inputLine {
	ch := make(chan inputLine)
	go func() {
		defer close(ch)
		for line, err := range it {
			select {
			case <-ctx.Done():
				return
			case ch <- inputLine{value: line, err: err}:
			}
			if err != nil {
				return
			}
		}
	}()
	return ch
}

func normalize(data string) string {
	return strings.TrimSpace(data)
}

// nolint:deadcode
func makePrintCallback() func(stats clistats.StatisticsClient) interface{} {
	builder := &strings.Builder{}
	return func(stats clistats.StatisticsClient) interface{} {
		builder.WriteRune('[')
		startedAt, _ := stats.GetStatic("startedAt")
		duration := time.Since(startedAt.(time.Time))
		builder.WriteString(fmtDuration(duration))
		builder.WriteRune(']')

		hosts, _ := stats.GetStatic("hosts")
		builder.WriteString(" | Hosts: ")
		builder.WriteString(clistats.String(hosts))

		requests, _ := stats.GetCounter("requests")
		total, _ := stats.GetCounter("total")

		var rps uint64
		if secs := duration.Seconds(); secs > 0 {
			rps = uint64(float64(requests) / secs)
		}
		var percent uint64
		if total > 0 {
			//nolint:gomnd // this is not a magic number
			percent = uint64(float64(requests) / float64(total) * 100.0)
		}

		builder.WriteString(" | RPS: ")
		builder.WriteString(clistats.String(rps))

		builder.WriteString(" | Requests: ")
		builder.WriteString(clistats.String(requests))
		builder.WriteRune('/')
		builder.WriteString(clistats.String(total))
		builder.WriteRune(' ')
		builder.WriteRune('(')
		builder.WriteString(clistats.String(percent))
		builder.WriteRune('%')
		builder.WriteRune(')')
		builder.WriteRune('\n')

		fmt.Fprintf(os.Stderr, "%s", builder.String())
		statString := builder.String()
		builder.Reset()
		return statString
	}
}

// preflightOutput opens the -o target once so an unwritable path fails
// before the scan instead of when the output worker first writes. Targets
// that already exist and are not regular files are skipped: opening and
// closing a FIFO here would send EOF to its reader, and HandleOutput
// re-opening it would then block waiting for a new one.
func (r *Runner) preflightOutput() error {
	if r.options.OutputFile == "" {
		return nil
	}
	if info, err := os.Stat(r.options.OutputFile); err == nil && !info.Mode().IsRegular() {
		return nil
	}
	outputFile, err := os.OpenFile(r.options.OutputFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("open output file %s: %w", r.options.OutputFile, err)
	}
	return outputFile.Close()
}

// Stop ends input dispatch. Lookups already running finish and their results
// are written before Run returns.
func (r *Runner) Stop() {
	r.stopOnce.Do(func() { close(r.stop) })
}

func (r *Runner) stopped() bool {
	select {
	case <-r.stop:
		return true
	default:
		return false
	}
}

// Interrupted reports whether Stop was called.
func (r *Runner) Interrupted() bool {
	return r.stopped()
}

// RemoveResumeConfig deletes the resume file once a resumed scan has finished.
func (r *Runner) RemoveResumeConfig() error {
	if !r.options.Resume || !fileutil.FileExists(DefaultResumeFile) {
		return nil
	}
	return os.Remove(DefaultResumeFile)
}

// SaveResumeConfig to file
func (r *Runner) SaveResumeConfig() error {
	// a resumed scan stopped before getting past the saved position: keep the
	// existing resume file instead of moving it back. A scan that did not load
	// a position (Index == 0) always records its own, so it never leaves an
	// earlier scan's file behind.
	index, from := r.resumePosition()
	if r.options.resumeCfg.Index > 0 && index <= r.options.resumeCfg.Index {
		return nil
	}
	var resumeCfg ResumeCfg
	resumeCfg.Index = index
	resumeCfg.ResumeFrom = from
	return goconfig.Save(resumeCfg, DefaultResumeFile)
}

// trackHost records the position of a host about to be offered to a worker.
func (r *Runner) trackHost(host string, cfg *ResumeCfg) {
	r.resumeMu.Lock()
	defer r.resumeMu.Unlock()
	if r.inflight == nil {
		r.inflight = make(map[string]int)
	}
	r.inflight[host] = cfg.currentIndex
}

// releaseHost marks a host as finished or never taken.
func (r *Runner) releaseHost(host string) {
	r.resumeMu.Lock()
	defer r.resumeMu.Unlock()
	delete(r.inflight, host)
}

// resumePosition returns the position to resume from: the position of the
// oldest host still being looked up, or the number of dispatched hosts when
// none is. No unfinished host lies before it, so a -resume never skips one.
func (r *Runner) resumePosition() (int, string) {
	r.resumeMu.Lock()
	defer r.resumeMu.Unlock()
	cfg := r.options.resumeCfg
	// with -wd nothing is printed until every lookup is done and the wildcard
	// filter has run, so a save from inside Run has no printed host to resume past
	if r.options.WildcardDomain != "" && !r.runDone.Load() {
		return cfg.Index, cfg.ResumeFrom
	}
	index, from := cfg.currentIndex, cfg.current
	for host, pos := range r.inflight {
		if pos < index {
			index, from = pos, host
		}
	}
	return index, from
}

func (r *Runner) Run() error {
	if r.options.Stream {
		return r.runStream()
	}

	defer r.runDone.Store(true)
	return r.run()
}

func (r *Runner) run() error {
	err := r.prepareInput()
	if errors.Is(err, errInterrupted) {
		return nil
	}
	if err != nil {
		return err
	}

	// Preflight the output file after prepareInput, so creating it cannot
	// turn an inline -l value into an input file.
	if err := r.preflightOutput(); err != nil {
		return err
	}

	// if resume is enabled inform the user
	if r.options.ShouldLoadResume() && r.options.resumeCfg.Index > 0 {
		gologger.Debug().Msgf("Resuming scan using file %s. Restarting at position %d: %s\n", DefaultResumeFile, r.options.resumeCfg.Index, r.options.resumeCfg.ResumeFrom)
	}

	r.startWorkers()

	r.wgresolveworkers.Wait()
	inputErr := <-r.inputErr
	var statsErr error
	if r.stats != nil {
		statsErr = r.stats.Stop()
	}

	close(r.outputchan)
	r.wgoutputworker.Wait()
	outputErr := <-r.outputErr

	if dropped := r.droppedDomains.Load(); dropped > 0 {
		fmt.Fprintf(os.Stderr, "[WRN] %d domains failed to resolve (consider increasing -retry or reducing -threads)\n", dropped)
	}
	if err := errors.Join(inputErr, r.workerErr, statsErr, outputErr); err != nil {
		return err
	}

	if r.options.WildcardDomain != "" {
		if err := r.filterWildcardHosts(); err != nil {
			return err
		}
	}

	return nil
}

func (r *Runner) lookupAndOutput(host string) error {
	if r.options.JSON {
		if data, ok := r.hm.Get(host); ok {
			var dnsData retryabledns.DNSData
			err := json.Unmarshal(data, &dnsData)
			if err != nil {
				return err
			}
			dnsDataJson, err := dnsData.JSON()
			if err != nil {
				return err
			}
			r.outputchan <- dnsDataJson
			return err
		}
	}

	r.outputchan <- host
	return nil
}

func (r *Runner) runStream() error {
	if err := r.preflightOutput(); err != nil {
		return err
	}

	r.startWorkers()

	r.wgresolveworkers.Wait()
	inputErr := <-r.inputErr

	close(r.outputchan)
	r.wgoutputworker.Wait()
	outputErr := <-r.outputErr

	if dropped := r.droppedDomains.Load(); dropped > 0 {
		fmt.Fprintf(os.Stderr, "[WRN] %d domains failed to resolve (consider increasing -retry or reducing -threads)\n", dropped)
	}

	return errors.Join(inputErr, r.workerErr, outputErr)
}

func (r *Runner) HandleOutput() error {
	// setup output
	var (
		foutput  *os.File
		writeErr error
	)
	if r.options.OutputFile != "" {
		foutput, writeErr = os.OpenFile(r.options.OutputFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	}
	for item := range r.outputchan {
		if foutput != nil && writeErr == nil {
			// writes to file without the terminal colors, unbuffered so that an
			// interrupt doesn't lose results that were already printed
			_, writeErr = foutput.WriteString(colorCodes.ReplaceAllString(item, "") + "\n")
		}
		// writes sequentially to stdout
		gologger.Silent().Msgf("%s\n", item)
	}
	if foutput != nil {
		writeErr = errors.Join(writeErr, foutput.Close())
	}
	if writeErr != nil {
		return fmt.Errorf("write output %s: %w", r.options.OutputFile, writeErr)
	}
	return nil
}

func (r *Runner) startOutputWorker() {
	// output worker
	r.outputchan = make(chan string)
	r.outputErr = make(chan error, 1)
	r.wgoutputworker.Add(1)
	go func() {
		defer r.wgoutputworker.Done()
		r.outputErr <- r.HandleOutput()
	}()
}

func (r *Runner) startWorkers() {
	r.inputErr = make(chan error, 1)
	go func() {
		if r.options.Stream {
			r.inputErr <- r.InputWorkerStream()
			return
		}
		r.InputWorker()
		r.inputErr <- nil
	}()

	r.startOutputWorker()
	// resolve workers
	for i := 0; i < r.options.Threads; i++ {
		r.wgresolveworkers.Add(1)
		go r.worker()
	}
}

func (r *Runner) recordWorkerError(err error) {
	r.workerErrOnce.Do(func() { r.workerErr = err })
}

// maxASNLookups bounds the addresses looked up for one host. A DNS answer
// carries up to about four thousand addresses inside the 64 KiB a message
// allows, and every one of them is a request to the ASN service, so the answer
// would otherwise decide how much of the user's quota a single host spends.
const maxASNLookups = 100

func (r *Runner) worker() {
	defer r.wgresolveworkers.Done()
	// the host this worker is looking up, released when it is done with it
	var held string
	defer func() { r.releaseHost(held) }()
	for domain := range r.workerchan {
		r.releaseHost(held)
		held = domain
		domain = inputHost(domain)
		// one DNS request is sent for each question type. The lock keeps the workers from
		// each collecting a part of their tokens and then sending all at the same time
		r.limiterMu.Lock()
		for range r.dnsx.QuestionTypesFor(domain) {
			r.limiter.Take()
		}
		r.limiterMu.Unlock()
		dnsData := dnsx.ResponseData{}
		// Ignoring errors as partial results are still good
		queryStart := time.Now()
		var queryErr error
		dnsData.DNSData, queryErr = r.dnsx.QueryMultiple(domain)
		dnsData.QueryTime = time.Since(queryStart).Round(time.Millisecond).String()
		if queryErr != nil {
			gologger.Debug().Msgf("query error for %s: %v", domain, queryErr)
		}
		// Just skipping nil responses (in case of critical errors)
		if dnsData.DNSData == nil {
			r.droppedDomains.Add(1)
			gologger.Debug().Msgf("no response for %s (query err: %v)", domain, queryErr)
			continue
		}

		if dnsData.Host == "" || dnsData.Timestamp.IsZero() {
			r.droppedDomains.Add(1)
			gologger.Debug().Msgf("incomplete response for %s (all retries exhausted)", domain)
			continue
		}

		failedLookup := r.isFailedLookup(&dnsData)

		// results from hosts file are always returned
		if !dnsData.HostsFile {
			// skip responses not having the expected response code
			if len(r.options.rcodes) > 0 {
				if _, ok := r.options.rcodes[dnsData.StatusCodeRaw]; !ok {
					if isFailedRcode(&dnsData) {
						r.recordFailedLookup(domain, dnsData.StatusCode)
					}
					continue
				}
			}
		}

		// SERVFAIL/REFUSED responses with no emittable records are resolver
		// failures rather than empty answers, so count them in droppedDomains
		// unless the active output mode will still emit this host.
		if failedLookup && !r.keepsFailedLookup(&dnsData) {
			r.recordFailedLookup(domain, dnsData.StatusCode)
			continue
		}

		if !r.options.Raw {
			dnsData.Raw = ""
		}

		if r.options.Trace {
			dnsData.TraceData, _ = r.dnsx.Trace(domain)
			if dnsData.TraceData != nil {
				for _, data := range dnsData.TraceData.DNSData {
					if r.options.Raw && data.RawResp != nil {
						rawRespString := data.RawResp.String()
						data.Raw = rawRespString
						// join the whole chain in raw field
						dnsData.Raw += fmt.Sprintln(rawRespString)
					}
					data.RawResp = nil
				}
			}
		}

		hasAxfrData := false
		if r.options.AXFR {
			axfrData, _ := r.dnsx.AXFR(domain)
			if axfrData != nil {
				dnsData.AXFRData = axfrData
				hasAxfrData = len(axfrData.DNSData) > 0
			}

			// if the query type is only AFXR then output only if we have results (ref: https://github.com/projectdiscovery/dnsx/issues/230#issuecomment-1256659249)
			if !r.options.explicitRecordTypes && len(r.dnsx.Options.QuestionTypes) == 1 && !hasAxfrData && !r.options.JSON {
				if failedLookup {
					r.recordFailedLookup(domain, dnsData.StatusCode)
				}
				continue
			}
		}
		// add flags for cdn
		if r.options.OutputCDN {
			if len(dnsData.A) > 0 || len(dnsData.AAAA) > 0 || len(dnsData.CNAME) > 0 {
				// reuse existing DNS response to avoid redundant lookups and ensure
				// consistency between reported records and CDN detection
				var cdnErr error
				dnsData.IsCDNIP, dnsData.CDNName, dnsData.CDNType, cdnErr = r.dnsx.CdnCheckRespData(dnsData.DNSData)
				if cdnErr != nil {
					gologger.Debug().Msgf("cdn check failed for %s: %v", domain, cdnErr)
				}
			} else {
				// fall back to a fresh lookup when the response lacks A/AAAA/CNAME records
				var cdnErr error
				dnsData.IsCDNIP, dnsData.CDNName, cdnErr = r.dnsx.CdnCheck(domain)
				if cdnErr != nil {
					gologger.Debug().Msgf("cdn check failed for %s: %v", domain, cdnErr)
				}
				if dnsData.IsCDNIP {
					dnsData.CDNType = "cdn"
				}
			}
		}
		if r.options.ASN {
			results := []*asnmap.Response{}
			ips := asnLookupTargets(domain, dnsData.A, dnsData.AAAA)
			if len(ips) == 0 {
				ips, _ = r.dnsx.Lookup(domain)
			}
			if len(ips) > maxASNLookups {
				gologger.Info().Msgf("%s: answer lists %d addresses, looking up the first %d", domain, len(ips), maxASNLookups)
				ips = ips[:maxASNLookups]
			}
			client, clientErr := r.asnLookupClient()
			if clientErr != nil {
				r.reportASNSetupError(clientErr)
			} else {
				for _, ip := range ips {
					data, err := client.GetData(ip)
					if err != nil {
						r.reportASNLookupError(err)
						continue
					}
					results = append(results, data...)
				}
			}
			if len(results) > 0 {
				cidrs, _ := asnmap.GetCIDR(results)
				dnsData.ASN = &dnsx.AsnResponse{
					AsNumber:  fmt.Sprintf("AS%v", results[0].ASN),
					AsName:    results[0].Org,
					AsCountry: results[0].Country,
				}
				dnsData.ASN.AsRange = uniqueCIDRs(cidrs)
			}
		}
		if r.options.AutoWildcard && r.shouldAutoFilterHost(domain, dnsData.DNSData) {
			continue
		}

		// if wildcard filtering just store the data
		if r.options.WildcardDomain != "" {
			if err := r.storeDNSData(dnsData.DNSData); err != nil {
				r.recordWorkerError(fmt.Errorf("store DNS data for %s: %w", domain, err))
			}
			continue
		}

		// if response type filter is set, we don't want to ignore them
		if len(r.options.responseTypeFilterMap) > 0 && r.shouldSkipRecord(&dnsData) {
			// hasSelectedRecord matches ANY unconditionally, so a host
			// rejected here still counts as a failed lookup under ANY.
			if isFailedRcode(&dnsData) && (r.options.ANY || !r.hasSelectedRecord(&dnsData)) {
				r.recordFailedLookup(domain, dnsData.StatusCode)
			}
			continue
		}

		// JSON, raw, and template output emit a whole host record at once, so
		// they must apply the record-type selectors themselves to stay
		// consistent with the text output, which only prints hosts that have a
		// matching record. AXFR keeps its own full-dump contract and is left untouched.
		// With -rcode the text output prints every host with a matching status code,
		// records or not (e.g. NXDOMAIN), so the record-type selectors don't apply.
		// With -rtf the text output prints any remaining record type rather than
		// only the queried ones, so keep hosts that still have at least one record.
		if (r.options.JSON || r.options.Raw || r.options.OutputTemplate != "") && r.skipsStructuredRecord(&dnsData) {
			continue
		}

		if r.options.OutputTemplate != "" {
			r.outputTemplateRecord(&dnsData)
			continue
		}

		if r.options.JSON {
			var marshalOptions []dnsx.MarshalOption
			if r.options.OmitRaw {
				marshalOptions = append(marshalOptions, dnsx.WithoutAllRecords())
			}
			jsons, err := dnsData.JSON(marshalOptions...)
			if err != nil {
				r.recordWorkerError(fmt.Errorf("encode DNS data for %s: %w", domain, err))
				continue
			}
			r.outputchan <- jsons
			continue
		}
		if r.options.Raw {
			r.outputchan <- dnsData.Raw
			continue
		}

		// Without -resp or -ro only the host is printed, so stop after the
		// first record type that has records instead of printing it once
		// per type.
		hostOnly := !r.options.Response && !r.options.ResponseOnly
		hostPrinted := false
		// one allowance per record type for this host, shared between the
		// per-type output and the -any merge, so a type that is printed under
		// its own label cannot print its allowance again under ANY
		allowance := newRecordAllowance()
		allow := func(queryType string, records []string) []string {
			return allowance.take(domain, queryType, records, r.printsValues())
		}
		outputRecordsWith := func(items interface{}, queryType string, bound func(string, []string) []string) {
			if hostOnly && hostPrinted {
				return
			}
			if r.printRecordType(domain, items, queryType, dnsData.CDNName, dnsData.ASN, bound) {
				hostPrinted = true
			}
		}
		outputRecords := func(items interface{}, queryType string) {
			outputRecordsWith(items, queryType, allow)
		}

		// if response type filter is set, then print filtered records, moved to below from above block
		// coz json and raw flag support
		if len(r.options.responseTypeFilterMap) > 0 {
			outputRecords(dnsData.A, "A")
			outputRecords(dnsData.AAAA, "AAAA")
			outputRecords(dnsData.CNAME, "CNAME")
			outputRecords(dnsData.MX, "MX")
			outputRecords(dnsData.NS, "NS")
			outputRecords(sliceutil.Dedupe(dnsData.GetSOARecords()), "SOA")
			outputRecords(dnsData.TXT, "TXT")
			outputRecords(dnsData.SRV, "SRV")
			outputRecords(dnsData.CAA, "CAA")
			outputRecords(dnsData.PTR, "PTR")
			continue
		}

		if r.options.hasRCodes {
			r.outputResponseCode(domain, dnsData.StatusCodeRaw)
			continue
		}

		if r.options.A {
			outputRecords(dnsData.A, "A")
		}
		if r.options.AAAA {
			outputRecords(dnsData.AAAA, "AAAA")
		}
		if r.options.CNAME {
			outputRecords(dnsData.CNAME, "CNAME")
		}
		if r.options.PTR {
			outputRecords(dnsData.PTR, "PTR")
		}
		if r.options.MX {
			outputRecords(dnsData.MX, "MX")
		}
		if r.options.NS {
			outputRecords(dnsData.NS, "NS")
		}
		if r.options.SOA {
			outputRecords(sliceutil.Dedupe(dnsData.GetSOARecords()), "SOA")
		}
		if r.options.TXT {
			outputRecords(dnsData.TXT, "TXT")
		}
		if r.options.SRV {
			outputRecords(dnsData.SRV, "SRV")
		}
		if r.options.CAA {
			outputRecords(dnsData.CAA, "CAA")
		}
		if r.options.ANY {
			// the merged list is printed under the ANY label, so normalize
			// each record type here: TXT and CAA values stay as-is, the
			// rest are lowercased like their per-type output
			// each type keeps its own allowance, so one type cannot spend
			// another's
			allParsedRecords := sliceutil.Merge(
				allow("A", lowercaseRecords(dnsData.A)),
				allow("AAAA", lowercaseRecords(dnsData.AAAA)),
				allow("CNAME", lowercaseRecords(dnsData.CNAME)),
				allow("MX", lowercaseRecords(dnsData.MX)),
				allow("PTR", lowercaseRecords(dnsData.PTR)),
				allow("SOA", lowercaseRecords(sliceutil.Dedupe(dnsData.GetSOARecords()))),
				allow("NS", lowercaseRecords(dnsData.NS)),
				allow("TXT", dnsData.TXT),
				allow("SRV", lowercaseRecords(dnsData.SRV)),
				allow("CAA", dnsData.CAA),
			)
			outputRecordsWith(allParsedRecords, "ANY", nil)
		}
		if r.options.TXT {
			outputRecords(dnsData.TXT, "TXT")
		}
		if r.options.SRV {
			outputRecords(dnsData.SRV, "SRV")
		}
		if r.options.CAA {
			outputRecords(dnsData.CAA, "CAA")
		}
		// with -axfr alone the transfer is the result, also when the zone
		// apex has no A record to print
		if hasAxfrData && !r.options.explicitRecordTypes && !hostPrinted && !r.options.ResponseOnly {
			r.outputchan <- domain
		}
	}
}

// maxPrintedRecords bounds the records printed for one record type of one host.
// A resolver can carry about four thousand records in a single answer inside the
// 64 KiB a DNS message allows, and one line is printed for each of them, so the
// answer would otherwise decide how much output one input line produces. The
// response itself is left whole: the checks that read it, and the JSON output,
// still see every record.
const maxPrintedRecords = 100

// boundRecords keeps the first maxPrintedRecords values of one record type and
// says how many the answer listed, so a truncated listing is never mistaken for
// the whole answer. A value is what is printed for a record: most types list one
// value per record, and a SOA record lists two, its NS and its Mbox.
// printsValues reports whether the output carries the values of a record type.
// Without -resp or -resp-only one line is printed for the host, so nothing of
// the answer is left out and a notice about the bound would describe output
// that never happened.
func (r *Runner) printsValues() bool {
	return r.options.Response || r.options.ResponseOnly
}

// truncationNotice says how many values an answer listed when only the first
// few of them are printed. It is empty when nothing was left out, and when no
// values are printed at all.
func truncationNotice(domain, queryType string, listed, printed int, printsValues bool) string {
	if !printsValues || listed <= printed {
		return ""
	}
	return fmt.Sprintf("%s: %s answer lists %d values, showing the first %d", domain, queryType, listed, printed)
}

// lookupASN asks the ASN service about one address or ASN, with a client built
// once per scan so the request follows the proxy the scan was started with.
func (r *Runner) lookupASN(input string) ([]*asnmap.Response, error) {
	client, err := r.asnLookupClient()
	if err != nil {
		return nil, err
	}
	return client.GetData(input)
}

func (r *Runner) asnLookupClient() (*asnmap.Client, error) {
	r.asnClientOnce.Do(func() {
		// a caller or a test may have set the client already
		if r.asnClient != nil {
			return
		}
		client, err := asnmap.NewClient()
		if err != nil {
			r.asnClientErr = err
			return
		}
		if r.options != nil && r.options.Proxy != "" {
			if _, err := client.SetProxy([]string{asnProxyURL(r.options.Proxy)}); err != nil {
				r.asnClientErr = err
				return
			}
		}
		r.asnClient = client
	})
	if r.asnClientErr != nil {
		return nil, r.asnClientErr
	}
	return r.asnClient, nil
}

// asnProxyURL gives a socks proxy the port the scan dialer would have used for
// it. asnmap dials the proxy before the request to check it, with the port it
// reads from the URL, so a bare host fails there while the DNS side works.
func asnProxyURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	// asnmap takes socks5 only; its dialer already lets the proxy resolve names
	if parsed.Scheme == "socks5h" {
		parsed.Scheme = "socks5"
	}
	if parsed.Port() == "" {
		parsed.Host = net.JoinHostPort(parsed.Hostname(), "1080")
	}
	return parsed.String()
}

// reportASNSetupError says once why the ASN client could not be built. Every
// lookup of the scan would fail the same way, and without this the enrichment
// would just be missing from the output. It is a warning and not a worker
// error: a scan whose DNS answers are fine still writes them, and with manual
// wildcard filtering the buffered answers are only written at the end.
func (r *Runner) reportASNSetupError(err error) {
	r.asnSetupErrOnce.Do(func() {
		gologger.Warning().Msgf("could not set up the asn client, asn enrichment is off for this scan: %s", err)
	})
}

// reportASNLookupError says once why an ASN lookup failed, for example when
// the proxy needs a login asnmap cannot send. Without it the ASN fields would
// just be missing from the output.
func (r *Runner) reportASNLookupError(err error) {
	r.asnLookupErrOnce.Do(func() {
		gologger.Warning().Msgf("asn lookup failed, asn data is missing for the hosts it failed for (first error): %s", err)
	})
}

// outputRecordType prints the records of one type and reports whether
// anything was printed.
func (r *Runner) outputRecordType(domain string, items interface{}, queryType, cdnName string, asn *dnsx.AsnResponse) bool {
	allowance := newRecordAllowance()
	return r.printRecordType(domain, items, queryType, cdnName, asn, func(qt string, records []string) []string {
		return allowance.take(domain, qt, records, r.printsValues())
	})
}

// recordAllowance is the per-type allowance of one host's output. The per-type
// output and the -any merge share it, so a type is printed at most the bound
// for the host however many of those paths print it.
type recordAllowance struct {
	printed map[string]int
	// announced records the types whose answer was already reported as longer
	// than the bound, so the -any merge does not announce the same answer again
	announced map[string]bool
	// printedInFull records the types whose whole answer was already printed
	// under its own label, so the -any merge does not print those values again
	printedInFull map[string]bool
}

func newRecordAllowance() *recordAllowance {
	return &recordAllowance{printed: map[string]int{}, announced: map[string]bool{}, printedInFull: map[string]bool{}}
}

// take keeps what is left of the type's allowance, says how many values the
// answer listed when it cuts the list, and returns nothing once the allowance
// is spent.
func (a *recordAllowance) take(domain, queryType string, records []string, printsValues bool) []string {
	if a.printedInFull[queryType] {
		return nil
	}
	remaining := maxPrintedRecords - a.printed[queryType]
	if remaining <= 0 {
		return nil
	}
	if len(records) > remaining {
		// the notice is about the answer being longer than the bound, so it is
		// said once for the type and not when the bound only cut a repeat of
		// values this host already printed
		if len(records) > maxPrintedRecords && !a.announced[queryType] {
			if notice := truncationNotice(domain, queryType, len(records), maxPrintedRecords, printsValues); notice != "" {
				gologger.Info().Msg(notice)
				a.announced[queryType] = true
			}
		}
		records = records[:remaining]
	}
	a.printed[queryType] += len(records)
	if len(records) <= maxPrintedRecords {
		a.printedInFull[queryType] = true
	}
	return records
}

// printRecordType prints the records of one type, bounding the lines it prints
// unless the caller already bounded each type it merged.
func (r *Runner) printRecordType(domain string, items interface{}, queryType, cdnName string, asn *dnsx.AsnResponse, bound func(string, []string) []string) bool {
	var details string
	if cdnName != "" {
		details = fmt.Sprintf(" [%s]", cdnName)
	}
	if asn != nil {
		details = fmt.Sprintf("%s %s", details, asn.String())
	}
	var records []string

	switch items := items.(type) {
	case []string:
		records = items
	case []retryabledns.SOA:
		for _, item := range items {
			records = append(records, item.NS, item.Mbox)
		}
	}

	if bound != nil {
		records = bound(queryType, records)
	}

	for _, item := range records {
		// domain-name records are case-insensitive and lowercased for
		// consistent output, but data records like TXT are opaque,
		// case-sensitive values (SPF, DKIM, verification tokens), and so
		// are the URLs and account URIs in CAA; ANY values are normalized
		// per record type before they get here
		if queryType != "TXT" && queryType != "CAA" && queryType != "ANY" {
			item = strings.ToLower(item)
		}
		if r.options.ResponseOnly {
			r.outputchan <- fmt.Sprintf("%s%s", item, details)
		} else if r.options.Response {
			r.outputchan <- fmt.Sprintf("%s [%s] [%s]%s", domain, r.aurora.Magenta(queryType), r.aurora.Green(item).String(), details)
		} else {
			// just prints out the domain if it has a record type and exit
			r.outputchan <- fmt.Sprintf("%s%s", domain, details)
			break
		}
	}
	return len(records) > 0
}

func lowercaseRecords(records []string) []string {
	lowered := make([]string, 0, len(records))
	for _, record := range records {
		lowered = append(lowered, strings.ToLower(record))
	}
	return lowered
}

func (r *Runner) outputResponseCode(domain string, responsecode int) {
	responseCodeExt, ok := dns.RcodeToString[responsecode]
	if !ok {
		// -rcode also takes codes that have no name
		responseCodeExt = strconv.Itoa(responsecode)
	}
	r.outputchan <- domain + " [" + responseCodeExt + "]"
}

func (r *Runner) hasSelectedRecord(dnsData *dnsx.ResponseData) bool {
	switch {
	case r.options.A && len(dnsData.A) > 0,
		r.options.AAAA && len(dnsData.AAAA) > 0,
		r.options.CNAME && len(dnsData.CNAME) > 0,
		r.options.NS && len(dnsData.NS) > 0,
		r.options.TXT && len(dnsData.TXT) > 0,
		r.options.SRV && len(dnsData.SRV) > 0,
		r.options.PTR && len(dnsData.PTR) > 0,
		r.options.MX && len(dnsData.MX) > 0,
		r.options.SOA && len(dnsData.SOA) > 0,
		r.options.CAA && len(dnsData.CAA) > 0,
		r.options.ANY:
		return true
	}
	return false
}

func (r *Runner) recordFailedLookup(domain, statusCode string) {
	r.droppedDomains.Add(1)
	gologger.Debug().Msgf("failed response for %s (status: %s)", domain, statusCode)
}

func isFailedRcode(dnsData *dnsx.ResponseData) bool {
	if dnsData.HostsFile {
		return false
	}
	return dnsData.StatusCodeRaw == dns.RcodeServerFailure || dnsData.StatusCodeRaw == dns.RcodeRefused
}

func (r *Runner) hasEmittableRecord(dnsData *dnsx.ResponseData) bool {
	if r.options.WildcardDomain != "" {
		return len(dnsData.A) > 0 || len(dnsData.AAAA) > 0
	}
	if len(r.options.responseTypeFilterMap) > 0 || r.options.ANY {
		return hasAnyRecord(dnsData)
	}
	return r.hasSelectedRecord(dnsData)
}

func (r *Runner) isFailedLookup(dnsData *dnsx.ResponseData) bool {
	if !isFailedRcode(dnsData) {
		return false
	}
	return !r.hasEmittableRecord(dnsData)
}

func (r *Runner) skipsStructuredRecord(dnsData *dnsx.ResponseData) bool {
	if !r.options.explicitRecordTypes || r.options.QueryAll || r.options.AXFR || r.options.hasRCodes {
		return false
	}
	if len(r.options.responseTypeFilterMap) > 0 {
		return !hasAnyRecord(dnsData)
	}
	return !r.hasSelectedRecord(dnsData)
}

func (r *Runner) keepsFailedLookup(dnsData *dnsx.ResponseData) bool {
	if r.options.WildcardDomain != "" {
		return false
	}
	if r.options.JSON || r.options.Raw || r.options.OutputTemplate != "" {
		return !r.skipsStructuredRecord(dnsData)
	}
	if r.options.hasRCodes && len(r.options.responseTypeFilterMap) == 0 {
		return true
	}
	return r.options.AXFR && !r.options.explicitRecordTypes && !r.options.ResponseOnly && len(r.options.responseTypeFilterMap) == 0
}

func hasAnyRecord(dnsData *dnsx.ResponseData) bool {
	return len(dnsData.A) > 0 ||
		len(dnsData.AAAA) > 0 ||
		len(dnsData.CNAME) > 0 ||
		len(dnsData.MX) > 0 ||
		len(dnsData.NS) > 0 ||
		len(dnsData.SOA) > 0 ||
		len(dnsData.TXT) > 0 ||
		len(dnsData.SRV) > 0 ||
		len(dnsData.CAA) > 0 ||
		len(dnsData.PTR) > 0
}

func (r *Runner) shouldSkipRecord(dnsData *dnsx.ResponseData) bool {
	for _, et := range r.options.responseTypeFilterMap {
		switch strings.ToLower(strings.TrimSpace(et)) {
		case "a":
			if len(dnsData.A) > 0 {
				return true
			}
		case "aaaa":
			if len(dnsData.AAAA) > 0 {
				return true
			}
		case "cname":
			if len(dnsData.CNAME) > 0 {
				return true
			}
		case "ns":
			if len(dnsData.NS) > 0 {
				return true
			}
		case "txt":
			if len(dnsData.TXT) > 0 {
				return true
			}
		case "mx":
			if len(dnsData.MX) > 0 {
				return true
			}
		case "soa":
			if len(dnsData.SOA) > 0 {
				return true
			}
		case "srv":
			if len(dnsData.SRV) > 0 {
				return true
			}
		case "ptr":
			if len(dnsData.PTR) > 0 {
				return true
			}
		case "caa":
			if len(dnsData.CAA) > 0 {
				return true
			}
		}
	}
	return false
}

func (r *Runner) storeDNSData(dnsdata *retryabledns.DNSData) error {
	dnsdata.RawResp = nil

	data, err := dnsdata.JSON()
	if err != nil {
		return err
	}
	return r.hm.Set(dnsdata.Host, []byte(data))
}

func (r *Runner) loadStoredDNSData(host string) (*retryabledns.DNSData, error) {
	data, ok := r.hm.Get(host)
	if !ok {
		return nil, errors.New("dns data not found")
	}

	var dnsdata retryabledns.DNSData
	if err := json.Unmarshal(data, &dnsdata); err != nil {
		return nil, err
	}

	return &dnsdata, nil
}

// Close running instance
func (r *Runner) Close() error {
	return r.hm.Close()
}

func (r *Runner) wildcardWorker() {
	defer r.wgwildcardworker.Done()

	for {
		job, more := <-r.wildcardworkerchan
		if !more {
			break
		}
		dnsdata, err := r.loadStoredDNSData(job.host)
		if err != nil {
			continue
		}
		r.ensureWildcardRoot(job.root)
		normalizedHost := normalizeWildcardHost(job.host)
		if aAnswers := dnsDataAAnswers(dnsdata); len(aAnswers) > 0 {
			if matched, _ := r.wildcardAResolver.LookupHost(normalizedHost, aAnswers); matched {
				_ = r.wildcards.Set(job.host, struct{}{})
				continue
			}
		}
		if aaaaAnswers := dnsDataAAAAAnswers(dnsdata); len(aaaaAnswers) > 0 {
			if matched, _ := r.wildcardAAAAResolver.LookupHost(normalizedHost, aaaaAnswers); matched {
				_ = r.wildcards.Set(job.host, struct{}{})
			}
		}
	}
}
