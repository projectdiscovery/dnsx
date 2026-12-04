package runner

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"

	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
)

const (
	stdinMarker = "-"
	Comma       = ","
	NewLine     = "\n"
)

// colorCodes matches the SGR escape sequences aurora adds for colored output.
var colorCodes = regexp.MustCompile(`\x1b\[[0-9;]*m`)

func linesInFile(fileName string) ([]string, error) {
	var result []string
	for line, err := range fileutil.Lines(fileName) {
		if err != nil {
			return nil, err
		}
		result = append(result, line)
	}
	return result, nil
}

// isURL tests a string to determine if it is a well-structured url or not.
func isURL(toTest string) bool {
	_, err := url.ParseRequestURI(toTest)
	if err != nil {
		return false
	}

	u, err := url.Parse(toTest)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}

	return true
}

func extractDomain(URL string) string {
	u, err := url.Parse(URL)
	if err != nil {
		return ""
	}

	return u.Hostname()
}

// prepareResolver returns the resolver with the default DNS port added, or an
// empty string for a blank entry so callers can skip it.
func prepareResolver(resolver string) string {
	resolver = strings.TrimSpace(resolver)
	if resolver == "" {
		return ""
	}
	if !strings.Contains(resolver, ":") {
		resolver += ":53"
	}
	return resolver
}

func fmtDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := d / time.Hour
	d -= h * time.Hour
	m := d / time.Minute
	d -= m * time.Minute
	s := d / time.Second
	return fmt.Sprintf("%d:%02d:%02d", h, m, s)
}

func asnLookupTargets(input string, a, aaaa []string) []string {
	targets := make([]string, 0, len(a)+len(aaaa)+1)
	seen := make(map[string]struct{}, cap(targets))
	add := func(ip string) {
		key := ip
		if parsed := net.ParseIP(ip); parsed != nil {
			key = parsed.String()
		}
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
		targets = append(targets, ip)
	}
	if iputil.IsIP(input) {
		add(input)
	}
	for _, ip := range a {
		add(ip)
	}
	for _, ip := range aaaa {
		add(ip)
	}
	return targets
}

func uniqueCIDRs(cidrs []*net.IPNet) []string {
	out := make([]string, 0, len(cidrs))
	seen := make(map[string]struct{}, len(cidrs))
	for _, cidr := range cidrs {
		key := cidr.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, key)
	}
	return out
}
