package cli

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseNetworkDestination(t *testing.T) {
	for _, test := range []struct {
		raw  string
		want networkDestination
		err  string
	}{
		{raw: "8.8.8.0/24:443=dns.google", want: networkDestination{Name: "dns.google", CIDR: "8.8.8.0/24", Protocol: "tcp", Port: 443}},
		{raw: "8.8.8.0/24/udp:53", want: networkDestination{CIDR: "8.8.8.0/24", Protocol: "udp", Port: 53}},
		{raw: "8.8.8.0/24", err: "expected"},
		{raw: "8.8.8.0/24/icmp:1", err: "protocol"},
		{raw: "8.8.8.1/24:443", err: "host bits"},
		{raw: "8.0.0.0/15:443", err: "/16 or narrower"},
		{raw: "10.0.0.0/24:443", err: "public IPv4"},
		{raw: "8.8.8.0/24:65536", err: "port"},
	} {
		got, err := parseNetworkDestination(test.raw)
		if test.err != "" {
			require.ErrorContains(t, err, test.err, test.raw)
			continue
		}
		require.NoError(t, err, test.raw)
		require.Equal(t, test.want, got, test.raw)
	}
}

func TestNetworkPolicyOptionsReplaceAndRemoveDestinations(t *testing.T) {
	policy := containerNetworkPolicy{Destinations: []containerDestination{
		{Name: "old", CIDR: "8.8.8.0/24", Protocol: "tcp", Port: 443},
		{CIDR: "9.9.9.0/24", Protocol: "udp", Port: 53},
	}}
	opts := networkPolicyOptions{allow: []string{"8.8.8.0/24:443=new"}, remove: []string{"9.9.9.0/24/udp:53"}}
	require.NoError(t, opts.apply(nil, &policy))
	require.Equal(t, []containerDestination{{Name: "new", CIDR: "8.8.8.0/24", Protocol: "tcp", Port: 443}}, policy.Destinations)

	opts = networkPolicyOptions{remove: []string{"9.9.9.0/24/udp:53"}}
	require.ErrorContains(t, opts.apply(nil, &policy), "matches no allowed destination")
}
