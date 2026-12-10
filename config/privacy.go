package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/sirupsen/logrus"
)

// DefaultEgressDenylist are the big-tech and tracking resolver/hosting destinations that are
// always refused in strict mode. privacy.egressDenylist adds to this list.
//
//nolint:gochecknoglobals
var DefaultEgressDenylist = []string{
	// Google
	"8.8.8.8", "8.8.4.4", "2001:4860::/32",
	"dns.google", "googleapis.com", "googleusercontent.com", "gstatic.com",
	// Cloudflare
	"1.1.1.1", "1.0.0.1", "2606:4700::/32",
	"cloudflare-dns.com", "one.one.one.one",
	// Microsoft / GitHub
	"githubusercontent.com", "github.com", "azureedge.net",
	// Amazon
	"amazonaws.com", "cloudfront.net",
	// Meta
	"facebook.com", "fbcdn.net", "facebook.net", "meta.com", "instagram.com", "whatsapp.net",
	// Apple
	"apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com", "apple-dns.net",
	// Akamai
	"akamai.net", "akamaiedge.net", "akamaihd.net", "akamai.com", "edgekey.net", "edgesuite.net",
}

// Privacy is the configuration of the privacy hardening ("strict mode").
type Privacy struct {
	// If true, the egress denylist is enforced, only encrypted or local upstreams are accepted, ECS is never
	// sent upstream, listeners default to localhost and the query log is limited to local sinks.
	Strict bool `default:"true" yaml:"strict"`
	// Hostnames/domain suffixes, IPs and CIDRs blocky never connects to in strict mode.
	// The built-in big-tech and tracking defaults always apply, entries here extend them.
	EgressDenylist []string `yaml:"egressDenylist"`

	matcher *egressMatcher
}

// IsEnabled implements `config.Configurable`.
func (c *Privacy) IsEnabled() bool {
	return c.Strict
}

// LogConfig implements `config.Configurable`.
func (c *Privacy) LogConfig(logger *logrus.Entry) {
	logger.Infof("strict = %t", c.Strict)
	logger.Infof("additional egressDenylist entries = %d", len(c.EgressDenylist))
}

// CheckHost returns an error if host (name or IP literal) is on the egress denylist.
func (c *Privacy) CheckHost(host string) error {
	if !c.Strict {
		return nil
	}

	m, err := c.getMatcher()
	if err != nil {
		return err
	}

	return m.checkHost(host)
}

// CheckIP returns an error if ip is on the egress denylist.
func (c *Privacy) CheckIP(ip net.IP) error {
	if !c.Strict {
		return nil
	}

	m, err := c.getMatcher()
	if err != nil {
		return err
	}

	return m.checkIP(ip)
}

func (c *Privacy) getMatcher() (*egressMatcher, error) {
	if c.matcher != nil {
		return c.matcher, nil
	}

	m, err := newEgressMatcher(append(append([]string{}, DefaultEgressDenylist...), c.EgressDenylist...))
	if err != nil {
		return nil, err
	}

	c.matcher = m

	return m, nil
}

type egressMatcher struct {
	ips      []net.IP
	nets     []*net.IPNet
	suffixes []string
}

func newEgressMatcher(entries []string) (*egressMatcher, error) {
	m := &egressMatcher{}

	for _, e := range entries {
		e = strings.ToLower(strings.TrimSpace(e))
		if e == "" {
			continue
		}

		switch {
		case strings.Contains(e, "/"):
			_, n, err := net.ParseCIDR(e)
			if err != nil {
				return nil, fmt.Errorf("privacy.egressDenylist: invalid CIDR %q: %w", e, err)
			}

			m.nets = append(m.nets, n)
		case net.ParseIP(e) != nil:
			m.ips = append(m.ips, net.ParseIP(e))
		default:
			m.suffixes = append(m.suffixes, strings.TrimPrefix(strings.TrimPrefix(e, "*"), "."))
		}
	}

	return m, nil
}

func (m *egressMatcher) checkHost(host string) error {
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	if host == "" {
		return nil
	}

	if i := strings.IndexByte(host, '%'); i >= 0 { // IPv6 zone
		host = host[:i]
	}

	if ip := net.ParseIP(host); ip != nil {
		return m.checkIP(ip)
	}

	for _, s := range m.suffixes {
		if host == s || strings.HasSuffix(host, "."+s) {
			return fmt.Errorf("host %q matches egressDenylist entry %q", host, s)
		}
	}

	return nil
}

func (m *egressMatcher) checkIP(ip net.IP) error {
	for _, d := range m.ips {
		if d.Equal(ip) {
			return fmt.Errorf("IP %s matches egressDenylist entry %q", ip, d)
		}
	}

	for _, n := range m.nets {
		if n.Contains(ip) {
			return fmt.Errorf("IP %s matches egressDenylist entry %q", ip, n)
		}
	}

	return nil
}

// isLocalTarget is true for loopback, RFC1918, ULA and link-local IP literals and "localhost".
func isLocalTarget(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}

	ip := net.ParseIP(strings.Trim(host, "[]"))

	return ip != nil && (ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast())
}

func (c *Privacy) checkUpstream(where string, u Upstream) error {
	if u.IsDefault() {
		return nil
	}

	var errs []error

	if err := c.CheckHost(u.Host); err != nil {
		errs = append(errs, err)
	}

	for _, ip := range u.IPs {
		if err := c.CheckIP(ip); err != nil {
			errs = append(errs, err)
		}
	}

	if u.Net == NetProtocolTcpUdp && !isLocalTarget(u.Host) {
		errs = append(errs, fmt.Errorf(
			"plain DNS (udp/tcp) to %q is not allowed, use tcp-tls (DoT), https (DoH) or quic (DoQ), "+
				"or a loopback/private address", u.Host))
	}

	if len(errs) == 0 {
		return nil
	}

	return fmt.Errorf("%s (%s): %w", where, u, errors.Join(errs...))
}

func (c *Privacy) checkURL(where, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return nil //nolint:nilerr // not a remote URL, other validation reports malformed values
	}

	if err := c.CheckHost(u.Hostname()); err != nil {
		return fmt.Errorf("%s (%s): %w", where, raw, err)
	}

	return nil
}

// localizeListen binds listen entries without host (e.g. "4000" or ":4000") to loopback.
func localizeListen(l ListenConfig) ListenConfig {
	out := make(ListenConfig, len(l))

	for i, a := range l {
		a = strings.TrimSpace(a)

		if _, err := strconv.ParseUint(a, 10, 16); err == nil {
			a = ":" + a
		}

		if strings.HasPrefix(a, ":") {
			a = "127.0.0.1" + a
		}

		out[i] = a
	}

	return out
}

func (c *Privacy) checkLocalAddr(where, addr string) error {
	if addr == "" || strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, "unix:") {
		return nil
	}

	host := addr
	if i := strings.Index(addr, "://"); i >= 0 {
		host = addr[i+3:]
	}

	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}

	if !isLocalTarget(host) {
		return fmt.Errorf("%s: remote target %q is not allowed in strict mode", where, addr)
	}

	return nil
}

// validatePrivacy enforces and applies the strict mode. It must run before the other validations.
func (cfg *Config) validatePrivacy(logger *logrus.Entry) error {
	p := &cfg.Privacy
	if !p.Strict {
		return nil
	}

	if _, err := p.getMatcher(); err != nil {
		return err
	}

	var errs []error

	add := func(err error) {
		if err != nil {
			errs = append(errs, err)
		}
	}

	for group, ups := range cfg.Upstreams.Groups {
		for i, u := range ups {
			add(p.checkUpstream(fmt.Sprintf("upstreams.groups.%s[%d]", group, i), u))
		}
	}

	for i, b := range cfg.BootstrapDNS {
		add(p.checkUpstream(fmt.Sprintf("bootstrapDns[%d]", i), b.Upstream))

		for _, ip := range b.IPs {
			add(p.CheckIP(ip))
		}
	}

	for domain, ups := range cfg.Conditional.Mapping.Upstreams {
		for i, u := range ups {
			add(p.checkUpstream(fmt.Sprintf("conditional.mapping.%s[%d]", domain, i), u))
		}
	}

	add(p.checkUpstream("clientLookup.upstream", cfg.ClientLookup.Upstream))

	checkSources := func(where string, sources []BytesSource) {
		for i, s := range sources {
			if s.Type == BytesSourceTypeHttp {
				add(p.checkURL(fmt.Sprintf("%s[%d]", where, i), s.From))
			}
		}
	}

	for g, s := range cfg.Blocking.Denylists {
		checkSources("blocking.denylists."+g, s)
	}

	for g, s := range cfg.Blocking.Allowlists {
		checkSources("blocking.allowlists."+g, s)
	}

	checkSources("hostsFile.sources", cfg.HostsFile.Sources)

	switch t := cfg.QueryLog.Type.String(); t {
	case "mysql", "postgresql", "timescale":
		add(fmt.Errorf("queryLog.type %q: remote database sinks are not allowed in strict mode, "+
			"use csv, csv-client, sqlite or console", t))
	case "dnstap":
		add(p.checkLocalAddr("queryLog.target (dnstap)", cfg.QueryLog.Target.Reveal()))
	}

	if cfg.Redis.Address != "" {
		add(p.checkLocalAddr("redis.address", cfg.Redis.Address))
	}

	for _, a := range cfg.Redis.SentinelAddresses {
		add(p.checkLocalAddr("redis.sentinelAddresses", a))
	}

	if len(errs) > 0 {
		return fmt.Errorf("privacy.strict: %w", errors.Join(errs...))
	}

	cfg.applyStrictOverrides(logger)

	return nil
}

func (cfg *Config) applyStrictOverrides(logger *logrus.Entry) {
	if cfg.ECS.Forward || cfg.ECS.IPv4Mask > 0 || cfg.ECS.IPv6Mask > 0 {
		logger.Warn("privacy.strict: ecs.forward and ecs masks are ignored, client subnet is never sent upstream")
	}

	cfg.ECS.Forward = false
	cfg.ECS.IPv4Mask = 0
	cfg.ECS.IPv6Mask = 0
	cfg.ECS.StripClientSubnet = true

	cfg.Ports.HTTP = localizeListen(cfg.Ports.HTTP)
	cfg.Ports.HTTPS = localizeListen(cfg.Ports.HTTPS)
	cfg.Pprof.Enable = false
	cfg.Caching.Prefetching = false
	cfg.Upstreams.UserAgent = ""
}

// egressCheck returns the connect-time check for util.SetEgressCheck, or nil if not strict.
func (c *Privacy) egressCheck() func(net.IP) error {
	if !c.Strict {
		return nil
	}

	return c.CheckIP
}
