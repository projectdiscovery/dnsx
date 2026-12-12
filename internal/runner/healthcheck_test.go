package runner

import (
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The connectivity probes must report Ok for a reachable address and Ko with
// the error for an unreachable one, and every successful dial must be closed
// (the UDP probe previously leaked its connection whenever the IPv6 check
// had failed) and bounded by the timeout.
func TestDialCheck(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer func() { require.NoError(t, listener.Close()) }()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()

	require.Equal(t, "Ok", dialCheck("tcp4", listener.Addr().String(), time.Second))

	closedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	closedAddr := closedListener.Addr().String()
	require.NoError(t, closedListener.Close())
	result := dialCheck("tcp4", closedAddr, time.Second)
	require.True(t, strings.HasPrefix(result, "Ko ("), "expected a Ko result for a closed port, got %q", result)

	// UDP dial succeeds without a handshake; the connection must still be closed
	require.Equal(t, "Ok", dialCheck("udp", "127.0.0.1:53", time.Second))
}
