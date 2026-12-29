package runner

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	fileutil "github.com/projectdiscovery/utils/file"
	iputil "github.com/projectdiscovery/utils/ip"
	"golang.org/x/net/idna"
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

// inputHost returns the host that the worker resolves for an input line.
func inputHost(item string) string {
	return hostToASCII(bareHost(item))
}

// bareHost returns the host of an input line as it was written.
func bareHost(item string) string {
	if isURL(item) {
		return extractDomain(item)
	}
	return normalizeHost(item)
}

// idnaProfile maps names like a browser does, but accepts the underscore of
// service labels (_dmarc.münchen.de) and hyphens in any position
// (r3---sn-abc.münchen.de).
var idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false), idna.CheckHyphens(false))

// hostToASCII converts an internationalized name to the punycode form stored
// in the DNS. ASCII names and names that can't be converted are kept as is, also
// when a fullwidth ":" or "/" would turn into a port or path separator.
func hostToASCII(host string) string {
	for i := 0; i < len(host); i++ {
		if host[i] >= utf8.RuneSelf {
			if ascii, err := idnaProfile.ToASCII(host); err == nil && normalizeHost(ascii) == ascii {
				return ascii
			}
			break
		}
	}
	return host
}

// classlessReverseName matches an RFC 2317 classless reverse name, with an
// optional port: numeric labels, one "<first>/<prefix length>" label, then
// in-addr.arpa (1.0/25.2.0.192.in-addr.arpa, with or without a trailing dot).
var classlessReverseName = regexp.MustCompile(`(?i)^((?:\d+\.)*\d+/\d+(?:\.\d+)*\.in-addr\.arpa\.?)(?::\d+)?$`)

func isScheme(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if i == 0 {
			if !isAlpha {
				return false
			}
			continue
		}
		isDigit := c >= '0' && c <= '9'
		if !isAlpha && !isDigit && c != '+' && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

// normalizeHost reduces an input item to the bare host to resolve. Input
// lines produced by other tools often carry a port and/or path suffix
// (e.g. naabu prints "host:port"), which the resolver cannot answer for.
// Bare IPv6 literals (which contain no port) are returned unchanged.
func normalizeHost(item string) string {
	// RFC 2317 classless reverse zones put "/" inside a label
	// (1.0/25.2.0.192.in-addr.arpa), so these names are already bare hosts. Only
	// that syntax is kept: a path that happens to end in ".arpa" is still a path.
	if m := classlessReverseName.FindStringSubmatch(item); m != nil {
		return m[1]
	}
	hasAuthority := false
	if i := strings.Index(item, "://"); i > 0 && isScheme(item[:i]) {
		item = item[i+3:]
		hasAuthority = true
	} else if strings.HasPrefix(item, "//") {
		// Network-path reference: an authority without a scheme.
		item = item[2:]
		hasAuthority = true
	}
	// Drop any path, query, or fragment component.
	if i := strings.IndexAny(item, "/?#"); i >= 0 {
		item = item[:i]
	}
	if hasAuthority {
		if i := strings.LastIndexByte(item, '@'); i >= 0 && i+1 < len(item) {
			item = item[i+1:]
		}
	}
	// Drop any port. SplitHostPort handles the bracketed IPv6 form; a bare
	// IPv6 literal makes it fail, in which case the input is kept as is.
	if host, _, err := net.SplitHostPort(item); err == nil {
		item = host
	}
	// Unwrap a bracketed IPv6 literal.
	item = strings.TrimPrefix(item, "[")
	item = strings.TrimSuffix(item, "]")
	return item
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
	// Alternate the families: the caller caps this list, and listing every A
	// address first would leave the IPv6 addresses out of the lookup whenever
	// a host has more A addresses than the cap.
	for i := 0; i < len(a) || i < len(aaaa); i++ {
		if i < len(a) {
			add(a[i])
		}
		if i < len(aaaa) {
			add(aaaa[i])
		}
	}
	return targets
}

// answerAddressCount reports how many of the looked-up targets came from the
// answer. An IP input is looked up as itself, and that address is not one the
// answer listed, so counting every target would claim a lookup that the total
// does not include.
func answerAddressCount(targets, a, aaaa []string) int {
	answer := make(map[string]struct{}, len(a)+len(aaaa))
	normalize := func(ip string) string {
		if parsed := net.ParseIP(ip); parsed != nil {
			return parsed.String()
		}
		return ip
	}
	for _, ip := range a {
		answer[normalize(ip)] = struct{}{}
	}
	for _, ip := range aaaa {
		answer[normalize(ip)] = struct{}{}
	}
	count := 0
	for _, target := range targets {
		if _, ok := answer[normalize(target)]; ok {
			count++
		}
	}
	return count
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
