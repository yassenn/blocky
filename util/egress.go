package util

import (
	"fmt"
	"net"
	"sync/atomic"
	"syscall"
	"time"
)

type egressCheckFn func(ip net.IP) error

//nolint:gochecknoglobals
var egressCheck atomic.Pointer[egressCheckFn]

// SetEgressCheck installs (or, with nil, removes) the check applied to the resolved IP of
// every outbound connection made through EgressDialer.
func SetEgressCheck(fn func(ip net.IP) error) {
	if fn == nil {
		egressCheck.Store(nil)

		return
	}

	c := egressCheckFn(fn)
	egressCheck.Store(&c)
}

// CheckEgress returns an error if the "ip:port" address is refused by the installed egress check.
func CheckEgress(address string) error {
	fn := egressCheck.Load()
	if fn == nil {
		return nil
	}

	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("egress: refusing to connect to unresolved address %q", address)
	}

	return (*fn)(ip)
}

// EgressDialer returns a dialer that checks the resolved destination IP against the egress check.
func EgressDialer() *net.Dialer {
	const timeout = 30 * time.Second

	return &net.Dialer{
		Timeout:   timeout,
		KeepAlive: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			return CheckEgress(address)
		},
	}
}
