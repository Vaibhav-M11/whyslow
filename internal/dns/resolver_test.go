package dns

import (
	"context"
	"testing"
	"time"
)

// These tests exercise real network lookups — appropriate for a package
// whose whole job is measuring real DNS behavior. The refused/timeout
// cases don't require internet access, only local TCP semantics.
func TestLookupOne(t *testing.T) {
	cases := []struct {
		name         string
		host         string
		resolverAddr string
		timeout      time.Duration
		wantErr      bool
		wantIPs      bool
		skipShort    bool
	}{
		{
			name:         "resolvable host via system default",
			host:         "example.com",
			resolverAddr: SystemResolver,
			timeout:      8 * time.Second,
			wantErr:      false,
			wantIPs:      true,
			skipShort:    true,
		},
		{
			name:         "resolvable host via Cloudflare",
			host:         "example.com",
			resolverAddr: Cloudflare,
			timeout:      8 * time.Second,
			wantErr:      false,
			wantIPs:      true,
			skipShort:    true,
		},
		{
			name:         "unresolvable host",
			host:         "this-domain-should-not-exist-ever.invalid",
			resolverAddr: Google,
			timeout:      8 * time.Second,
			wantErr:      true,
			skipShort:    true,
		},
		{
			name:         "resolver connection refused",
			host:         "example.com",
			resolverAddr: "127.0.0.1:1",
			timeout:      2 * time.Second,
			wantErr:      true,
		},
		{
			name: "resolver times out",
			host: "example.com",
			// 192.0.2.0/24 is reserved for documentation/testing (RFC
			// 5737) and never answers, so the dial blocks until the
			// context deadline instead of failing fast.
			resolverAddr: "192.0.2.1:53",
			timeout:      500 * time.Millisecond,
			wantErr:      true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.skipShort && testing.Short() {
				t.Skip("requires network access")
			}

			ctx, cancel := context.WithTimeout(context.Background(), tc.timeout)
			defer cancel()

			result := lookupOne(ctx, tc.host, tc.resolverAddr)

			if result.Resolver != tc.resolverAddr {
				t.Errorf("Resolver = %q, want %q", result.Resolver, tc.resolverAddr)
			}

			if tc.wantErr && result.Err == nil {
				t.Errorf("Err = nil, want an error")
			}
			if !tc.wantErr && result.Err != nil {
				t.Errorf("Err = %v, want nil", result.Err)
			}

			if tc.wantIPs && len(result.IPs) == 0 {
				t.Errorf("IPs = %v, want at least one address", result.IPs)
			}

			// The dial must respect the context deadline rather than
			// hanging on DialTimeout (which is much longer).
			if result.Duration > tc.timeout+time.Second {
				t.Errorf("Duration = %v, want roughly <= %v", result.Duration, tc.timeout)
			}
		})
	}
}
