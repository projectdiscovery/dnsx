package runner

import (
	"bytes"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

func goroutinesMatching(needle string) int {
	buf := make([]byte, 1<<20)
	n := runtime.Stack(buf, true)
	return bytes.Count(buf[:n], []byte(needle))
}

func TestStoppedCIDRPreparationDoesNotLeakProducer(t *testing.T) {
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	defer func() { _ = hm.Close() }()

	r := &Runner{
		options: &Options{Domains: "173.0.84.0/24"},
		hm:      hm,
		stop:    make(chan struct{}),
	}
	r.Stop()

	beforeMap := goroutinesMatching("mapcidr.IpAddresses")
	err = r.prepareInput()
	require.ErrorIs(t, err, errInterrupted)

	_, n, err := net.ParseCIDR("192.0.2.0/24")
	require.NoError(t, err)
	err = forEachIPNetIP([]*net.IPNet{n}, func(host string) error {
		_, err := r.addHostToHMap(host)
		return err
	})
	require.ErrorIs(t, err, errInterrupted)

	deadline := time.Now().Add(200 * time.Millisecond)
	for time.Now().Before(deadline) {
		if goroutinesMatching("mapcidr.IpAddresses") == beforeMap {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	require.Equal(t, beforeMap, goroutinesMatching("mapcidr.IpAddresses"), "CIDR/ASN producer goroutine leaked after Stop")
}

func TestForEachCIDRBoundaries(t *testing.T) {
	var got []string
	require.NoError(t, forEachCIDRIP("173.0.84.1/30", func(ip string) error {
		got = append(got, ip)
		return nil
	}))
	require.Equal(t, []string{"173.0.84.0", "173.0.84.1", "173.0.84.2", "173.0.84.3"}, got)

	var last []string
	require.NoError(t, forEachCIDRIP("255.255.255.255/32", func(ip string) error {
		last = append(last, ip)
		return nil
	}))
	require.Equal(t, []string{"255.255.255.255"}, last)

	var v6 []string
	require.NoError(t, forEachCIDRIP("2001:db8::/126", func(ip string) error {
		v6 = append(v6, ip)
		return nil
	}))
	require.Equal(t, []string{"2001:db8::", "2001:db8::1", "2001:db8::2", "2001:db8::3"}, v6)

	_, n1, err := net.ParseCIDR("192.0.2.0/31")
	require.NoError(t, err)
	_, n2, err := net.ParseCIDR("198.51.100.0/32")
	require.NoError(t, err)
	var asnGot []string
	require.NoError(t, forEachIPNetIP([]*net.IPNet{n1, nil, n2}, func(ip string) error {
		asnGot = append(asnGot, ip)
		return nil
	}))
	require.Equal(t, []string{"192.0.2.0", "192.0.2.1", "198.51.100.0"}, asnGot)

	var leadingZero []string
	require.NoError(t, forEachCIDRIP("192.0.2.1/032", func(ip string) error {
		leadingZero = append(leadingZero, ip)
		return nil
	}))
	require.Equal(t, []string{"192.0.2.1"}, leadingZero)

	var mapped []string
	require.NoError(t, forEachCIDRIP("::ffff:192.0.2.1/128", func(ip string) error {
		mapped = append(mapped, ip)
		return nil
	}))
	require.Equal(t, []string{"192.0.2.1"}, mapped)
}
