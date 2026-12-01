package runner

import (
	"net"
	"reflect"
	"testing"
)

func TestASNLookupTargets(t *testing.T) {
	tests := []struct {
		name  string
		input string
		a     []string
		aaaa  []string
		want  []string
	}{
		{"ip input is looked up once", "1.1.1.1", nil, nil, []string{"1.1.1.1"}},
		{"ip input already in A records", "1.1.1.1", []string{"1.1.1.1"}, nil, []string{"1.1.1.1"}},
		{"ipv6 only host", "example.com", nil, []string{"2606:4700::1111"}, []string{"2606:4700::1111"}},
		{"a and aaaa", "example.com", []string{"93.184.216.34", "93.184.216.34"}, []string{"2606:2800::1"}, []string{"93.184.216.34", "2606:2800::1"}},
		{"equivalent ipv6 spellings", "example.com", nil, []string{"2606:4700::1111", "2606:4700:0:0:0:0:0:1111"}, []string{"2606:4700::1111"}},
		{"no addresses", "example.com", nil, nil, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := asnLookupTargets(tt.input, tt.a, tt.aaaa); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("asnLookupTargets() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestUniqueCIDRs(t *testing.T) {
	var cidrs []*net.IPNet
	for _, s := range []string{"1.1.1.0/24", "2606:4700::/32", "1.1.1.0/24", "2606:4700::/32"} {
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			t.Fatal(err)
		}
		cidrs = append(cidrs, n)
	}
	want := []string{"1.1.1.0/24", "2606:4700::/32"}
	if got := uniqueCIDRs(cidrs); !reflect.DeepEqual(got, want) {
		t.Errorf("uniqueCIDRs() = %v, want %v", got, want)
	}
}
