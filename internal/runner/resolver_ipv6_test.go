package runner

import "testing"

func TestPrepareResolverIPv6(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"8.8.8.8", "8.8.8.8:53"},
		{"8.8.8.8:5353", "8.8.8.8:5353"},
		{"dns.google", "dns.google:53"},
		{"2001:4860:4860::8888", "[2001:4860:4860::8888]:53"},
		{"::1", "[::1]:53"},
		{"[2001:4860:4860::8888]", "[2001:4860:4860::8888]:53"},
		{"[2001:4860:4860::8888]:5353", "[2001:4860:4860::8888]:5353"},
	}
	for _, tc := range tests {
		if got := prepareResolver(tc.in); got != tc.want {
			t.Errorf("prepareResolver(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}
