package runner

import (
	"fmt"
	"strings"
	"testing"
)

// TestASNLookupTargetsIncludeBothFamilies keeps the address cap from eating one
// family. A host with more A addresses than the cap has to keep its IPv6
// addresses in the list that gets looked up, otherwise -asn answers from IPv4
// only while the answer carried IPv6 as well.
func TestASNLookupTargetsIncludeBothFamilies(t *testing.T) {
	a := make([]string, maxASNLookups+20)
	for i := range a {
		a[i] = fmt.Sprintf("10.%d.%d.%d", i/65536, (i/256)%256, i%256)
	}
	aaaa := []string{"2001:db8::1", "2001:db8::2"}

	targets := asnLookupTargets("example.test", a, aaaa)
	if len(targets) > maxASNLookups {
		targets = targets[:maxASNLookups]
	}
	v6 := 0
	for _, ip := range targets {
		if strings.Contains(ip, ":") {
			v6++
		}
	}
	if v6 == 0 {
		t.Errorf("no IPv6 address among the first %d targets, the answer carried %d", maxASNLookups, len(aaaa))
	}
}
