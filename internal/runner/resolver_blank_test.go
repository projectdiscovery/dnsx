package runner

import "testing"

func TestPrepareResolver(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"1.1.1.1", "1.1.1.1:53"},
		{" 8.8.8.8 ", "8.8.8.8:53"},
		{"1.1.1.1:5353", "1.1.1.1:5353"},
		{"", ""},
		{"   ", ""},
		{"\t", ""},
	}
	for _, tt := range tests {
		if got := prepareResolver(tt.in); got != tt.want {
			t.Errorf("prepareResolver(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
