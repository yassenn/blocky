package config

import (
	"net"

	"github.com/creasty/defaults"
	"github.com/sirupsen/logrus"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

var _ = Describe("Privacy", func() {
	var p Privacy

	BeforeEach(func() {
		p = Privacy{}
		Expect(defaults.Set(&p)).Should(Succeed())
	})

	It("is strict by default", func() {
		Expect(p.Strict).Should(BeTrue())
		Expect(p.IsEnabled()).Should(BeTrue())
	})

	Describe("egress denylist matching", func() {
		DescribeTable("hosts and IPs",
			func(host string, denied bool) {
				err := p.CheckHost(host)
				if denied {
					Expect(err).Should(HaveOccurred())
				} else {
					Expect(err).ShouldNot(HaveOccurred())
				}
			},
			Entry("exact IP", "8.8.8.8", true),
			Entry("cloudflare IP", "1.0.0.1", true),
			Entry("google v6 CIDR", "2001:4860:4860::8888", true),
			Entry("cloudflare v6 CIDR", "2606:4700:4700::1111", true),
			Entry("domain", "dns.google", true),
			Entry("subdomain suffix", "foo.bar.googleapis.com", true),
			Entry("trailing dot and case", "DNS.Google.", true),
			Entry("akamai suffix", "e1.a.akamaiedge.net", true),
			Entry("not a suffix match", "notgithub.com", false),
			Entry("unrelated domain", "dns.quad9.net", false),
			Entry("private IP", "192.168.1.1", false),
		)

		It("extends the defaults with user entries", func() {
			p.EgressDenylist = []string{"*.tracker.example", "203.0.113.0/24", "198.51.100.7"}

			Expect(p.CheckHost("a.tracker.example")).ShouldNot(Succeed())
			Expect(p.CheckIP(net.ParseIP("203.0.113.9"))).ShouldNot(Succeed())
			Expect(p.CheckIP(net.ParseIP("198.51.100.7"))).ShouldNot(Succeed())
			Expect(p.CheckHost("github.com")).ShouldNot(Succeed())
		})

		It("rejects an invalid CIDR", func() {
			p.EgressDenylist = []string{"10.0.0.0/99"}

			Expect(p.CheckHost("example.com")).Should(MatchError(ContainSubstring("invalid CIDR")))
		})

		It("allows everything when not strict", func() {
			p.Strict = false

			Expect(p.CheckHost("8.8.8.8")).Should(Succeed())
		})
	})

	Describe("strict validation", func() {
		var cfg Config

		BeforeEach(func() {
			var err error

			cfg, err = WithDefaults[Config]()
			Expect(err).Should(Succeed())
			cfg.Upstreams.Groups = UpstreamGroups{
				UpstreamDefaultCfgName: {{Net: NetProtocolTcpTls, Host: "dns.example.org", Port: 853}},
			}
		})

		validate := func() error { return cfg.validatePrivacy(logrus.NewEntry(logrus.New())) }

		It("accepts an encrypted, non-denied upstream", func() {
			Expect(validate()).Should(Succeed())
		})

		It("refuses a denied upstream host and names the entry", func() {
			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolHttps, Host: "dns.google", Port: 443, Path: "/dns-query"},
			}

			Expect(validate()).Should(MatchError(ContainSubstring("upstreams.groups.default[0]")))
		})

		It("refuses a denied upstream IP even over DoT", func() {
			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolTcpTls, Host: "1.1.1.1", Port: 853},
			}

			Expect(validate()).Should(MatchError(ContainSubstring("egressDenylist")))
		})

		It("refuses resolved stamp IPs on the denylist", func() {
			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolTcpTls, Host: "dns.example.org", Port: 853, IPs: []net.IP{net.ParseIP("8.8.4.4")}},
			}

			Expect(validate()).Should(HaveOccurred())
		})

		It("refuses plain DNS to a public IP but allows a private one", func() {
			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolTcpUdp, Host: "9.9.9.9", Port: 53},
			}
			Expect(validate()).Should(MatchError(ContainSubstring("plain DNS")))

			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolTcpUdp, Host: "192.168.1.1", Port: 53},
				{Net: NetProtocolTcpUdp, Host: "fd00::1", Port: 53},
				{Net: NetProtocolTcpUdp, Host: "127.0.0.1", Port: 5353},
			}
			Expect(validate()).Should(Succeed())
		})

		It("refuses a denied bootstrap entry", func() {
			cfg.BootstrapDNS = BootstrapDNS{{Upstream: Upstream{Net: NetProtocolTcpTls, Host: "cloudflare-dns.com", Port: 853}}}

			Expect(validate()).Should(MatchError(ContainSubstring("bootstrapDns[0]")))
		})

		It("refuses a denied conditional and clientLookup upstream", func() {
			cfg.Conditional.Mapping.Upstreams = map[string][]Upstream{
				"lan": {{Net: NetProtocolTcpTls, Host: "x.amazonaws.com", Port: 853}},
			}
			cfg.ClientLookup.Upstream = Upstream{Net: NetProtocolTcpTls, Host: "8.8.8.8", Port: 853}

			err := validate()
			Expect(err).Should(MatchError(ContainSubstring("conditional.mapping.lan[0]")))
			Expect(err).Should(MatchError(ContainSubstring("clientLookup.upstream")))
		})

		It("refuses denied list download URLs", func() {
			cfg.Blocking.Denylists = map[string][]BytesSource{
				"ads": {{Type: BytesSourceTypeHttp, From: "https://raw.githubusercontent.com/a/b/list.txt"}},
			}
			cfg.HostsFile.Sources = []BytesSource{{Type: BytesSourceTypeHttp, From: "https://github.com/hosts"}}

			err := validate()
			Expect(err).Should(MatchError(ContainSubstring("blocking.denylists.ads[0]")))
			Expect(err).Should(MatchError(ContainSubstring("hostsFile.sources[0]")))
		})

		It("refuses remote query log sinks", func() {
			cfg.QueryLog.Type = QueryLogTypeMysql
			Expect(validate()).Should(MatchError(ContainSubstring("remote database sinks")))

			cfg.QueryLog.Type = QueryLogTypeCsvClient
			Expect(validate()).Should(Succeed())
		})

		It("refuses remote redis but allows loopback and sockets", func() {
			cfg.Redis.Address = "redis.example.org:6379"
			Expect(validate()).Should(MatchError(ContainSubstring("redis.address")))

			cfg.Redis.Address = "127.0.0.1:6379"
			Expect(validate()).Should(Succeed())

			cfg.Redis.Address = "/var/run/redis.sock"
			Expect(validate()).Should(Succeed())
		})

		It("applies the hardening overrides", func() {
			cfg.ECS.Forward = true
			cfg.ECS.IPv4Mask = 24
			cfg.Ports.HTTP = ListenConfig{"4000", ":4001", "10.0.0.1:4002"}
			cfg.Pprof.Enable = true
			cfg.Caching.Prefetching = true
			cfg.Upstreams.UserAgent = "ua"

			Expect(validate()).Should(Succeed())

			Expect(cfg.ECS.Forward).Should(BeFalse())
			Expect(cfg.ECS.IPv4Mask).Should(BeZero())
			Expect(cfg.ECS.StripClientSubnet).Should(BeTrue())
			Expect(cfg.Ports.HTTP).Should(Equal(ListenConfig{"127.0.0.1:4000", "127.0.0.1:4001", "10.0.0.1:4002"}))
			Expect(cfg.Pprof.Enable).Should(BeFalse())
			Expect(cfg.Caching.Prefetching).Should(BeFalse())
			Expect(cfg.Upstreams.UserAgent).Should(BeEmpty())
		})

		It("does nothing when strict is off", func() {
			cfg.Privacy.Strict = false
			cfg.Upstreams.Groups[UpstreamDefaultCfgName] = []Upstream{
				{Net: NetProtocolTcpUdp, Host: "8.8.8.8", Port: 53},
			}

			Expect(validate()).Should(Succeed())
		})
	})
})
