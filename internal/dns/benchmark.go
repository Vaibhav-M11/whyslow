package dns

// BenchmarkHosts is the fixed set of hostnames for comparing resolvers. Each
// has a large, anycast-backed authoritative DNS service that answered in
// 10–15 ms in testing, so a slow lookup points at the resolver or network
// rather than a distant name server. The providers are spread out so that no
// resolver benefits from sharing a network with most of the names. See
// docs/dns-timing.md for the measurements and the names that were rejected.
var BenchmarkHosts = []string{
	"mariadb.org",   // Cloudflare
	"python.org",    // AWS Route 53
	"reddit.com",    // AWS Route 53
	"microsoft.com", // Azure DNS
	"bing.com",      // Azure DNS
	"go.dev",        // Google Cloud DNS
	"apple.com",     // Apple's own anycast servers
	"mozilla.org",   // Akamai
}
