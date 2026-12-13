package endpoint

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
)

func TestDialValidatesAllAnswersAndPinsEachConnection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		answers []string
		pin     string
		want    bool
	}{
		{"public", []string{"8.8.8.8"}, "", true}, {"mixed", []string{"8.8.8.8", "10.0.0.5"}, "", false}, {"metadata", []string{"169.254.169.254"}, "", false}, {"mapped loopback", []string{"::ffff:127.0.0.1"}, "", false}, {"private", []string{"10.0.0.5"}, "10.0.0.5", true}, {"private pin changed to public", []string{"8.8.8.8"}, "10.0.0.5", false}, {"cloud metadata v6", []string{"fd00:ec2::254"}, "fd00:ec2::254", false}, {"other private", []string{"10.0.0.6"}, "10.0.0.5", false}, {"NAT64", []string{"64:ff9b::7f00:1"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var values []netip.Addr
			for _, s := range tc.answers {
				values = append(values, netip.MustParseAddr(s))
			}
			pin, _ := netip.ParseAddr(tc.pin)
			calls := 0
			lookups := 0
			dial := pinnedDial("rpc.example", "443", pin, false, func(context.Context, string, string) ([]netip.Addr, error) { lookups++; return values, nil }, func(_ context.Context, _, target string) (net.Conn, error) {
				calls++
				if target != net.JoinHostPort(values[0].Unmap().String(), "443") {
					t.Fatal("unvalidated dial", target)
				}
				return nil, nil
			})
			_, e := dial(context.Background(), "tcp", "rpc.example:443")
			if (e == nil) != tc.want || lookups != 1 || (calls > 0) != tc.want {
				t.Fatal(calls, lookups, e)
			}
			values = []netip.Addr{netip.MustParseAddr("127.0.0.1")}
			before := calls
			_, e = dial(context.Background(), "tcp", "rpc.example:443")
			if !errors.Is(e, errDenied) || before != calls {
				t.Fatal("rebound address reached")
			}
		})
	}
}

func TestFailedResolutionReportsDNSBeforeDial(t *testing.T) {
	resolve := func(context.Context, string, string) ([]netip.Addr, error) {
		return nil, errors.New("private DNS details")
	}
	d := pinnedDial("rpc.example", "443", netip.Addr{}, false, resolve, nil)
	if _, err := d(context.Background(), "tcp", "rpc.example:443"); err != ErrDNS {
		t.Fatal(err)
	}
}
