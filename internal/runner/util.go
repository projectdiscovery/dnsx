package runner

import (
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	fileutil "github.com/projectdiscovery/utils/file"
)

const (
	stdinMarker = "-"
	Comma       = ","
	NewLine     = "\n"
)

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

// normalizeHost reduces an input item to the bare host to resolve. Input
// lines produced by other tools often carry a port and/or path suffix
// (e.g. naabu prints "host:port"), which the resolver cannot answer for.
// Bare IPv6 literals (which contain no port) are returned unchanged.
func normalizeHost(item string) string {
	// Drop any path component.
	if i := strings.IndexByte(item, '/'); i >= 0 {
		item = item[:i]
	}
	// Drop any port. SplitHostPort handles the bracketed IPv6 form; a bare
	// IPv6 literal makes it fail, in which case the input is kept as is.
	if host, _, err := net.SplitHostPort(item); err == nil {
		item = host
	} else if strings.Count(item, ":") == 1 {
		// "host:" with an empty port section.
		item, _, _ = strings.Cut(item, ":")
	}
	// Unwrap a bracketed IPv6 literal.
	item = strings.TrimPrefix(item, "[")
	item = strings.TrimSuffix(item, "]")
	return item
}

func prepareResolver(resolver string) string {
	resolver = strings.TrimSpace(resolver)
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
