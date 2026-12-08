package runner

import (
	"fmt"
	"net"
	"runtime"
	"strings"
	"time"

	"github.com/projectdiscovery/goflags"
	fileutil "github.com/projectdiscovery/utils/file"
)

// dialCheck probes connectivity with a bounded timeout and always closes a
// successful connection. A plain net.Dial has no timeout, so a filtered
// network could hang the health check for minutes, and the UDP probe used
// to leak its connection whenever the IPv6 check had failed (it closed u
// only when c6 was non-nil).
func dialCheck(network, address string, timeout time.Duration) string {
	conn, err := net.DialTimeout(network, address, timeout)
	if err != nil {
		return fmt.Sprintf("Ko (%s)", err)
	}
	_ = conn.Close()
	return "Ok"
}

// dialCheckTimeout bounds every connectivity probe of the health check.
const dialCheckTimeout = 5 * time.Second

func DoHealthCheck(options *Options, flagSet *goflags.FlagSet) string {
	// RW permissions on config file
	cfgFilePath, _ := flagSet.GetConfigFilePath()
	var test strings.Builder
	fmt.Fprintf(&test, "Version: %s\n", version)
	fmt.Fprintf(&test, "Operative System: %s\n", runtime.GOOS)
	fmt.Fprintf(&test, "Architecture: %s\n", runtime.GOARCH)
	fmt.Fprintf(&test, "Go Version: %s\n", runtime.Version())
	fmt.Fprintf(&test, "Compiler: %s\n", runtime.Compiler)

	var testResult string
	ok, err := fileutil.IsReadable(cfgFilePath)
	if ok {
		testResult = "Ok"
	} else {
		testResult = "Ko"
	}
	if err != nil {
		testResult += fmt.Sprintf(" (%s)", err)
	}
	fmt.Fprintf(&test, "Config file \"%s\" Read => %s\n", cfgFilePath, testResult)
	ok, err = fileutil.IsWriteable(cfgFilePath)
	if ok {
		testResult = "Ok"
	} else {
		testResult = "Ko"
	}
	if err != nil {
		testResult += fmt.Sprintf(" (%s)", err)
	}
	fmt.Fprintf(&test, "Config file \"%s\" Write => %s\n", cfgFilePath, testResult)
	fmt.Fprintf(&test, "IPv4 connectivity to scanme.sh:80 => %s\n", dialCheck("tcp4", "scanme.sh:80", dialCheckTimeout))
	fmt.Fprintf(&test, "IPv6 connectivity to scanme.sh:80 => %s\n", dialCheck("tcp6", "scanme.sh:80", dialCheckTimeout))
	fmt.Fprintf(&test, "UDP connectivity to scanme.sh:53 => %s\n", dialCheck("udp", "scanme.sh:53", dialCheckTimeout))

	return test.String()
}
