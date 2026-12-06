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
	add := func(in string) bool {
		added, err := r.addHostToHMap(in)
		if err != nil {
			t.Fatal(err)
		}
		return added
	}
	if !add("example.com:80") {
		t.Fatal("first input should be added")
	}
	for _, in := range []string{"example.com:443", "example.com", "example.com/path", "https://example.com/a"} {
		if add(in) {
			t.Fatalf("%q normalizes to a host already added and must not be added again", in)
		}
	}
	if !add("other.com:80") {
		t.Fatal("a different host must still be added")
	}
}
