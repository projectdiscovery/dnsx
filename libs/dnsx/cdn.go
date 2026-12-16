package dnsx

import (
	"errors"
	"fmt"
	"net"
	"strings"

	miekgdns "github.com/miekg/dns"
	retryabledns "github.com/projectdiscovery/retryabledns"
	"github.com/projectdiscovery/retryabledns/hostsfile"
	iputil "github.com/projectdiscovery/utils/ip"
)

var parseHostsFile = hostsfile.ParseDefault

// cdnHosts returns the system hosts file entries for this client, parsed once
// and keyed by lower-case name so lookups match hostnames case-insensitively.
func (d *DNSX) cdnHosts() map[string][]string {
	d.hostsOnce.Do(func() {
		parsed, _ := parseHostsFile()
		d.hosts = make(map[string][]string, len(parsed))
		for name, ips := range parsed {
			key := strings.ToLower(name)
			d.hosts[key] = append(d.hosts[key], ips...)
		}
	})
	return d.hosts
}

// CdnCheck verifies if the given ip is part of Cdn ranges. The addresses are
// resolved with the client's own resolvers (BaseResolvers, Proxy, Timeout)
// like every other lookup of this package: net.LookupIP always uses the system
// resolver, so a name only the configured resolver knows resolved nowhere and
// the CDN was reported as absent.
func (d *DNSX) CdnCheck(domain string) (bool, string, error) {
	if d.cdn == nil {
		return false, "", errors.New("cdn client not initialized")
	}
	var ips []string
	if iputil.IsIP(domain) {
		ips = []string{domain}
	} else if hostIPs, ok := d.cdnHosts()[strings.ToLower(domain)]; ok {
		ips = hostIPs
	} else {
		dnsdata, err := d.dnsClient.Query(domain, miekgdns.TypeA)
		if err != nil {
			return false, "", fmt.Errorf("lookup %s: %w", domain, err)
		}
		if dnsdata != nil {
			ips = dnsdata.A
		}
	}
	ipv4Ips := []net.IP{}
	for _, ip := range ips {
		if parsed := net.ParseIP(ip); parsed != nil && iputil.IsIPv4(parsed) {
			ipv4Ips = append(ipv4Ips, parsed)
		}
	}
	return d.cdnCheckIPv4s(domain, ipv4Ips)
}

// cdnCheckIPv4s checks every resolved IPv4 address against the known
// provider ranges: a domain can be served by several providers at once, so
// checking only the first address misses a CDN behind a later one. The domain
// is kept for the error, which a library caller logs on its own.
func (d *DNSX) cdnCheckIPv4s(domain string, ipv4Ips []net.IP) (bool, string, error) {
	if len(ipv4Ips) < 1 {
		return false, "", fmt.Errorf("no IPV4s found in lookup for %v", domain)
	}
	for _, ip := range ipv4Ips {
		ipAddr := ip.String()
		if !iputil.IsIP(ipAddr) {
			return false, "", fmt.Errorf("%s is not a valid ip", ipAddr)
		}
		if matched, name, err := d.cdn.CheckCDN(ip); err != nil {
			return false, "", err
		} else if matched {
			return true, name, nil
		}
	}
	return false, "", nil
}

// CdnCheckRespData verifies if the given DNS response data is part of known CDN/WAF/Cloud ranges,
// avoiding additional DNS lookups by reusing already-resolved data.
func (d *DNSX) CdnCheckRespData(dnsdata *retryabledns.DNSData) (matched bool, value string, itemType string, err error) {
	if d.cdn == nil {
		return false, "", "", errors.New("cdn client not initialized")
	}
	return d.cdn.CheckDNSResponse(dnsdata)
}
