package runner

import (
	"testing"

	"github.com/projectdiscovery/hmap/store/hybrid"
)

func TestAddHostToHMapDedupesNormalizedHosts(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultMemoryOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = hm.Close() }()
	r := &Runner{hm: hm}
	if !r.addHostToHMap("example.com:80") {
		t.Fatal("first input should be added")
	}
	for _, in := range []string{"example.com:443", "example.com", "example.com/path"} {
		if r.addHostToHMap(in) {
			t.Fatalf("%q normalizes to a host already added and must not be added again", in)
		}
	}
	if !r.addHostToHMap("other.com:80") {
		t.Fatal("a different host must still be added")
	}
}
