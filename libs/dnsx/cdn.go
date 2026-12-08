package dnsx

import (
	"errors"
	"fmt"
	"net"

	retryabledns "github.com/projectdiscovery/retryabledns"
	iputil "github.com/projectdiscovery/utils/ip"
)

// CdnCheck verifies if the given ip is part of Cdn ranges
func (d *DNSX) CdnCheck(domain string) (bool, string, error) {
	if d.cdn == nil {
		return false, "", errors.New("cdn client not initialized")
	}
	ips, err := net.LookupIP(domain)
	if err != nil {
		return false, "", err
	}
	ipv4Ips := []net.IP{}
	for _, ip := range ips {
		if iputil.IsIPv4(ip) {
			ipv4Ips = append(ipv4Ips, ip)
		}
	}
	return d.cdnCheckIPv4s(ipv4Ips)
}

// cdnCheckIPv4s checks every resolved IPv4 address against the known
// provider ranges: a domain can be served by several providers at once, so
// checking only the first address misses a CDN behind a later one.
func (d *DNSX) cdnCheckIPv4s(ipv4Ips []net.IP) (bool, string, error) {
	if len(ipv4Ips) < 1 {
		return false, "", errors.New("no IPV4s found")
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
