// Package diagnostic turns raw dns and traceroute measurements into a
// verdict (DNS-bound, routing-bound, or hop-latency-bound), and owns the
// privilege-detection fallback: when traceroute can't run unprivileged,
// it reports DNS-only results instead of failing the whole run.
package diagnostic
