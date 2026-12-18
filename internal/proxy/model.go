package proxy

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/alexvikman/nginx-proxy/internal/docker"
)

// Paths used inside the container. They match upstream nginx-proxy so that
// existing volume mounts keep working.
const (
	CertDir     = "/etc/nginx/certs"
	VhostDir    = "/etc/nginx/vhost.d"
	HtpasswdDir = "/etc/nginx/htpasswd"
	HTMLDir     = "/usr/share/nginx/html"

	// NetworkInternalConf is the allow list included for NETWORK_ACCESS=internal.
	NetworkInternalConf = "/etc/nginx/network_internal.conf"

	maxHostsPerContainer     = 100
	maxACMEHostsPerContainer = 50
	maxHostLen               = 253
	maxMatcherLen            = 256
)

// FS answers whether optional config files exist. It is an interface so the
// model can be tested without touching the real filesystem.
type FS interface {
	Exists(path string) bool
}

// OSFS checks the real filesystem.
type OSFS struct{}

// Exists reports whether path exists.
func (OSFS) Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Config is everything the nginx template needs.
type Config struct {
	Settings
	Upstreams      []*Upstream
	VHosts         []*VHost
	DefaultCert    bool   // default.crt and default.key exist and TRUST_DEFAULT_CERT is on
	ProxyConf      bool   // /etc/nginx/proxy.conf replaces the default proxy settings
	DHParam        string // path to a dhparam file, if any
	ErrorPage      bool   // custom 50x page exists
	DefaultHTTPSet bool   // a vhost is the default_server on the HTTP port
	DefaultTLSSet  bool   // a vhost is the default_server on the HTTPS port

	// ACME lists the certificates the built-in ACME client should obtain.
	ACME []ACMERequest
}

// ForwardedForVar returns the nginx variable used for X-Forwarded-For across
// HTTP, gRPC, FastCGI and uWSGI backends.
func (c *Config) ForwardedForVar() string {
	if c.TrustedProxies.Empty() && c.TrustDownstreamProxy {
		return "$proxy_add_x_forwarded_for"
	}
	return "$remote_addr"
}

// ACMERequest is one domain that should get a certificate.
type ACMERequest struct {
	Domain       string
	Email        string
	DirectoryURL string
}

// Upstream is an nginx upstream{} block.
type Upstream struct {
	Name        string
	VHost       string // host of the VHost this upstream belongs to
	Servers     []string
	Keepalive   string // "disabled" or a number
	LoadBalance string
}

// VHost is one server_name with its locations.
type VHost struct {
	Host              string
	IsRegex           bool
	Default           bool
	ServeHTTP         bool
	ServeHTTPS        bool
	Redirect          bool
	HSTS              string // "" when disabled
	SSLPolicy         string
	HTTP2             bool
	HTTP3             bool
	Cert              string // certificate base name in CertDir, "" when HTTPS has no usable cert
	ChainFile         bool
	DHParam           string
	ClientCA          string // path to client CA certificate for mTLS, "" when disabled
	ClientCRL         string // path to client certificate revocation list, "" when none
	VerifyClient      string // nginx ssl_verify_client value when ClientCA is set
	VerifyDepth       string // nginx ssl_verify_depth value, "" for default
	ServerTokens      string
	NonGetRedirect    string
	ExternalHTTPSPort string
	ACMEChallenge     bool
	Include           string // server-level include file, "" when none
	Locations         []*Location
	DefaultRoot       string // return value for "location /" when no container serves "/"

	fileKeys []string // names the host's files are looked up under, see fileKeys
}

// RedirectHost returns the host placed in HTTP-to-HTTPS redirects. On a
// default_server, reflecting $host would turn any unknown Host header into
// an open redirect; use the configured host name directly when it is exact.
func (vh *VHost) RedirectHost() string {
	if vh.Default && !vh.IsRegex && !strings.Contains(vh.Host, "*") && !strings.HasPrefix(vh.Host, ".") && vh.Host != "_" {
		return vh.Host
	}
	return "$host"
}

// hostFile returns the first dir/<key><suffix> that exists, or "".
func (vh *VHost) hostFile(fs FS, dir, suffix string) string {
	for _, k := range vh.fileKeys {
		if p := dir + "/" + k + suffix; fs.Exists(p) {
			return p
		}
	}
	return ""
}

// fileKeys returns the names under which the files of a host are looked up
// in vhost.d, htpasswd and certs: the SHA-1 of a regex host, else the host as
// the container wrote it and then in lower case. Leading-dot hosts (".app.test",
// which nginx matches for both app.test and *.app.test) also look up without
// the dot so per-host htpasswd and vhost.d files cannot be bypassed.
func fileKeys(host string) []string {
	if strings.HasPrefix(host, "~") {
		return []string{sha1hex(host)}
	}
	var keys []string
	add := func(k string) {
		if k != "" && !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	add(host)
	add(strings.ToLower(host))
	if trimmed, ok := strings.CutPrefix(host, "."); ok {
		add(trimmed)
		add(strings.ToLower(trimmed))
	}
	return keys
}

// Location is one location{} block inside a vhost.
type Location struct {
	Path      string
	Override  string // include file that replaces the whole block
	Proto     string
	Upstream  string
	Dest      string
	Root      string
	Internal  bool
	Keepalive bool
	AuthFile  string
	AuthRealm string
	Include   string
}

type backend struct {
	ctr  *docker.Container
	env  map[string]string
	addr string // ip:port, "" when unreachable
}

// Build creates the nginx model from the running containers. self is the
// proxy's own container, or nil when it is unknown.
func Build(s Settings, containers []*docker.Container, self *docker.Container, fs FS) *Config {
	defer warnings.rotate()
	cfg := &Config{Settings: s}
	cfg.ProxyConf = fs.Exists("/etc/nginx/proxy.conf")
	cfg.ErrorPage = fs.Exists(HTMLDir + "/errors/50x.html")
	// Whether the default certificate is used is decided per host: a
	// container label can turn it on or off regardless of the proxy setting.
	defaultCertOK := certUsable(fs, "default")
	cfg.DefaultCert = s.TrustDefaultCert && defaultCertOK
	for _, p := range []string{"/etc/nginx/dhparam/dhparam.pem", CertDir + "/dhparam.pem"} {
		if fs.Exists(p) {
			cfg.DHParam = p
			break
		}
	}

	containers = slices.Clone(containers)
	slices.SortFunc(containers, func(a, b *docker.Container) int { return strings.Compare(a.Name, b.Name) })

	selfNets := map[string]bool{}
	selfHost := false
	if self != nil {
		selfHost = self.HostConfig.NetworkMode == "host"
		for name := range self.NetworkSettings.Networks {
			selfNets[name] = true
		}
	}

	// host -> path -> backends, keeping first-seen order for determinism.
	type pathGroup struct {
		path     string
		backends []backend
	}
	type hostGroup struct {
		host  string
		paths []*pathGroup
	}
	var hosts []*hostGroup
	byHost := map[string]*hostGroup{}
	acmeIdx := map[string]int{} // hostKey -> index in cfg.ACME

	for _, ctr := range containers {
		if self != nil && ctr.ID == self.ID {
			continue
		}
		env := ctr.Env()
		if len(splitList(env["VIRTUAL_HOST"])) == 0 {
			continue
		}
		if err := validateContainer(env, ctr.Config.Labels); err != nil {
			warn("ignoring container with unsafe configuration", "container", ctr.ShortName(), "err", err)
			continue
		}
		vhosts := slices.DeleteFunc(splitList(env["VIRTUAL_HOST"]), func(h string) bool {
			if !safeHost(h) {
				warn("ignoring unsafe VIRTUAL_HOST entry", "container", ctr.ShortName(), "host", h)
				return true
			}
			if reservedHost(h) {
				warn("ignoring VIRTUAL_HOST entry that looks like a generated upstream name", "container", ctr.ShortName(), "host", h)
				return true
			}
			return false
		})
		if len(vhosts) == 0 {
			continue
		}
		if env["VIRTUAL_HOST_MULTIPORTS"] != "" {
			warn("VIRTUAL_HOST_MULTIPORTS is not supported yet, using VIRTUAL_HOST", "container", ctr.ShortName())
		}
		b := backend{ctr: ctr, env: env, addr: address(ctr, env, containers, self, selfNets, selfHost, s.PreferIPv6Network)}
		if b.addr == "" {
			warn("container shares no network with nginx-proxy, ignoring for routing and ACME", "container", ctr.ShortName())
		}
		path := env["VIRTUAL_PATH"]
		if path == "" {
			path = "/"
		}
		for _, h := range vhosts {
			// nginx compares server and upstream names without regard to
			// case, so A.test and a.test are one host. The first spelling
			// seen names it, which keeps vhost.d and cert file names working.
			key := hostKey(h)
			hg := byHost[key]
			if hg == nil {
				hg = &hostGroup{host: h}
				byHost[key] = hg
				hosts = append(hosts, hg)
			}
			var pg *pathGroup
			for _, p := range hg.paths {
				if p.path == path {
					pg = p
				}
			}
			if pg == nil {
				pg = &pathGroup{path: path}
				hg.paths = append(hg.paths, pg)
			}
			pg.backends = append(pg.backends, b)
		}

		if s.ACMEEnabled && b.addr != "" {
			dir := s.ACMECAURI
			if parseBool(env, "LETSENCRYPT_TEST", false) {
				dir = LetsEncryptStaging
			}
			email := strings.TrimSpace(env["LETSENCRYPT_EMAIL"])
			if email == "" {
				email = s.DefaultEmail
			}
			for _, d := range splitList(env["LETSENCRYPT_HOST"]) {
				if strings.ContainsAny(d, "*~") {
					warn("wildcard and regex hosts cannot use HTTP-01 ACME, skipping", "host", d)
					continue
				}
				if !ValidDomain(d) {
					warn("ignoring invalid LETSENCRYPT_HOST entry", "container", ctr.ShortName(), "host", d)
					continue
				}
				// A container only gets certificates for hosts it serves.
				if !slices.ContainsFunc(vhosts, func(h string) bool { return hostKey(h) == hostKey(d) }) {
					warn("ignoring LETSENCRYPT_HOST entry that is not in the container's VIRTUAL_HOST", "container", ctr.ShortName(), "host", d)
					continue
				}
				// Always normalize ACME domain names to lower case so Linux
				// filesystems do not create duplicate certificates on case changes.
				req := ACMERequest{Domain: strings.ToLower(byHost[hostKey(d)].host), Email: email, DirectoryURL: dir}
				// When containers disagree on the CA, the proxy's own CA
				// wins, so a LETSENCRYPT_TEST container cannot put a staging
				// certificate on a host another container serves.
				if i, ok := acmeIdx[hostKey(d)]; ok {
					if cfg.ACME[i].DirectoryURL != s.ACMECAURI && dir == s.ACMECAURI {
						cfg.ACME[i] = req
					}
					continue
				}
				acmeIdx[hostKey(d)] = len(cfg.ACME)
				cfg.ACME = append(cfg.ACME, req)
			}
		}
	}

	for _, hg := range hosts {
		var allBackends []backend
		for _, pg := range hg.paths {
			allBackends = append(allBackends, pg.backends...)
		}
		hostBackends := activeBackends(allBackends)
		first := hostBackends[0]
		vh := &VHost{
			Host:     hg.host,
			IsRegex:  strings.HasPrefix(hg.host, "~"),
			fileKeys: fileKeys(hg.host),
		}
		vh.Default = s.DefaultHost != "" && hostKey(hg.host) == hostKey(s.DefaultHost)
		vh.SSLPolicy = strictestSSLPolicy(s, hg.host, hostBackends)
		vh.ServerTokens = strings.TrimSpace(first.env["SERVER_TOKENS"])
		vh.HTTP2 = labelBool(first.ctr, "http2.enable", s.EnableHTTP2)
		// HTTP/3 is opt-in at the proxy level: containers may disable it, never enable it.
		vh.HTTP3 = s.EnableHTTP3 && labelBool(first.ctr, "http3.enable", true)
		vh.NonGetRedirect = labelOr(first.ctr, "non-get-redirect", s.NonGetRedirect)
		// As for VIRTUAL_PORT, render the parsed number: "+8443" is a valid
		// integer but not a valid port in a redirect URL.
		vh.ExternalHTTPSPort = s.HTTPSPort
		if n, err := strconv.Atoi(strings.TrimSpace(first.env["EXTERNAL_HTTPS_PORT"])); err == nil {
			vh.ExternalHTTPSPort = strconv.Itoa(n)
		}
		vh.ACMEChallenge = envOr(first.env, "ACME_HTTP_CHALLENGE_LOCATION", strconv.FormatBool(s.ACMEChallenge)) != "false"

		// Certificate selection, in the same order as upstream nginx-proxy.
		if !vh.IsRegex {
			vh.Cert = selectCert(fs, hg.host, hostCertName(hg.host, hostBackends))
		}
		if vh.Cert == "" && defaultCertOK && labelBool(first.ctr, "trust-default-cert", s.TrustDefaultCert) {
			vh.Cert = "default"
		}
		if vh.Cert != "" {
			vh.ChainFile = fs.Exists(CertDir + "/" + vh.Cert + ".chain.pem")
			if p := CertDir + "/" + vh.Cert + ".dhparam.pem"; fs.Exists(p) {
				vh.DHParam = p
			}
			ca, crl := selectClientCA(fs, vh)
			verify := strictestVerifyClient(s, hg.host, ca != "", hostBackends)
			switch verify {
			case "", "off":
			case "on", "optional":
				if ca == "" {
					warn("SSL_VERIFY_CLIENT requested without a client CA certificate; refusing HTTPS handshakes until <host>.ca.crt or default.ca.crt is mounted",
						"host", hg.host, "mode", verify)
					vh.Cert = ""
					vh.ChainFile = false
					vh.DHParam = ""
				} else {
					vh.ClientCA = ca
					vh.ClientCRL = crl
					vh.VerifyClient = verify
					vh.VerifyDepth = hostVerifyDepth(s, hostBackends)
				}
			case "optional_no_ca":
				vh.ClientCA = ca
				vh.ClientCRL = crl
				vh.VerifyClient = verify
				if ca != "" {
					vh.VerifyDepth = hostVerifyDepth(s, hostBackends)
				}
			}
		}

		method := strictestHTTPSMethod(s, hg.host, hostBackends)
		if vh.Cert == "" && (method == "redirect" || method == "nohttp") &&
			enableHTTPOnMissingCert(s, hostBackends) {
			method = "noredirect"
		}
		vh.ServeHTTP = method != "nohttp"
		vh.ServeHTTPS = method != "nohttps"
		vh.Redirect = method == "redirect"
		if hsts := hostHSTS(s, hg.host, hostBackends); hsts != "off" && method != "noredirect" && vh.Cert != "" {
			vh.HSTS = hsts
		}

		if p := vh.hostFile(fs, VhostDir, ""); p != "" {
			vh.Include = p
		} else if fs.Exists(VhostDir + "/default") {
			vh.Include = VhostDir + "/default"
		}

		hasRoot := false
		for _, pg := range hg.paths {
			if pg.path == "/" {
				hasRoot = true
			}
			active := activeBackends(pg.backends)
			up := buildUpstream(s, hg.host, pg.path, active)
			cfg.Upstreams = append(cfg.Upstreams, up)
			vh.Locations = append(vh.Locations, buildLocation(fs, vh, pg.path, up, active))
		}
		if !hasRoot && s.DefaultRoot != "none" {
			vh.DefaultRoot = s.DefaultRoot
		}

		if vh.Default {
			cfg.DefaultHTTPSet = vh.ServeHTTP
			cfg.DefaultTLSSet = vh.ServeHTTPS
		}
		cfg.VHosts = append(cfg.VHosts, vh)
	}
	return cfg
}

// Files lists the optional files the rendered configuration refers to.
// Their content is read by nginx, not rendered, so a change to any of them
// needs a reload even when the generated configuration is unchanged.
func (c *Config) Files() []string {
	var files []string
	add := func(p string) {
		if p != "" {
			files = append(files, p)
		}
	}
	add(c.DHParam)
	if c.ProxyConf {
		add("/etc/nginx/proxy.conf")
	}
	if c.DefaultCert {
		add(CertDir + "/default.crt")
		add(CertDir + "/default.key")
	}
	for _, vh := range c.VHosts {
		if vh.Cert != "" {
			add(CertDir + "/" + vh.Cert + ".crt")
			add(CertDir + "/" + vh.Cert + ".key")
		}
		add(vh.DHParam)
		add(vh.ClientCA)
		add(vh.ClientCRL)
		add(vh.Include)
		for _, l := range vh.Locations {
			add(l.Override)
			add(l.AuthFile)
			add(l.Include)
			if l.Internal {
				add(NetworkInternalConf)
			}
		}
	}
	slices.Sort(files)
	return slices.Compact(files)
}

func buildUpstream(s Settings, host, path string, backends []backend) *Upstream {
	name := host
	if path != "/" {
		name += "-" + sha1hex(path)
	}
	if s.SHA1UpstreamName || strings.ContainsAny(host, "*~") {
		name = sha1hex(name)
	}
	up := &Upstream{Name: name, VHost: host}
	seen := map[string]bool{}
	for _, b := range backends {
		if b.addr != "" && !seen[b.addr] {
			seen[b.addr] = true
			up.Servers = append(up.Servers, b.addr)
		}
		if lb := strings.TrimSpace(b.ctr.Config.Labels[labelPrefix+"loadbalance"]); lb != "" && up.LoadBalance == "" {
			up.LoadBalance = lb
		}
	}
	keepalive := labelOr(backends[0].ctr, "keepalive", "auto")
	switch {
	case keepalive == "disabled" || len(up.Servers) == 0:
		up.Keepalive = "disabled"
	case keepalive == "auto":
		up.Keepalive = strconv.Itoa(2 * len(up.Servers))
	default:
		if n, err := strconv.Atoi(keepalive); err == nil && n > 0 {
			up.Keepalive = strconv.Itoa(n)
		} else {
			warn("invalid keepalive label, using auto", "value", keepalive)
			up.Keepalive = strconv.Itoa(2 * len(up.Servers))
		}
	}
	return up
}

func buildLocation(fs FS, vh *VHost, path string, up *Upstream, backends []backend) *Location {
	b := backends[0]
	hash := sha1hex(path)
	if p := vh.hostFile(fs, VhostDir, "_"+hash+"_location_override"); p != "" {
		return &Location{Path: path, Override: p}
	}
	if p := vh.hostFile(fs, VhostDir, "_location_override"); path == "/" && p != "" {
		return &Location{Path: path, Override: p}
	}
	proto := envOr(b.env, "VIRTUAL_PROTO", "http")
	switch proto {
	case "http", "https", "uwsgi", "fastcgi", "grpc", "grpcs":
	default:
		warn("unknown VIRTUAL_PROTO, using http", "host", vh.Host, "proto", proto)
		proto = "http"
	}
	loc := &Location{
		Path:      path,
		Proto:     proto,
		Upstream:  up.Name,
		Dest:      b.env["VIRTUAL_DEST"],
		Root:      envOr(b.env, "VIRTUAL_ROOT", "/var/www/public"),
		Internal:  internalOnly(vh.Host, backends),
		Keepalive: up.Keepalive != "disabled",
	}
	if p := vh.hostFile(fs, HtpasswdDir, "_"+hash); p != "" {
		loc.AuthFile = p
		loc.AuthRealm = "Restricted " + vh.Host + path
	} else if p := vh.hostFile(fs, HtpasswdDir, ""); p != "" {
		loc.AuthFile = p
		loc.AuthRealm = "Restricted " + vh.Host
	}
	// nginx expands variables in the realm and reads "\" as an escape, so a
	// regex host or path cannot be shown in it: "$" at the end of a regex
	// would even make nginx reject the configuration.
	if loc.AuthFile != "" && (vh.IsRegex || strings.ContainsAny(loc.AuthRealm, `$\`)) {
		loc.AuthRealm = "Restricted access"
	}
	if p := vh.hostFile(fs, VhostDir, "_"+hash+"_location"); p != "" {
		loc.Include = p
	} else if p := vh.hostFile(fs, VhostDir, "_location"); p != "" {
		loc.Include = p
	} else if fs.Exists(VhostDir + "/default_location") {
		loc.Include = VhostDir + "/default_location"
	}
	return loc
}

// activeBackends returns the reachable backends if at least one shares a
// network with nginx-proxy; otherwise it returns backends unchanged so a lone
// unreachable container still produces a down placeholder upstream.
func activeBackends(backends []backend) []backend {
	var reachable []backend
	for _, b := range backends {
		if b.addr != "" {
			reachable = append(reachable, b)
		}
	}
	if len(reachable) > 0 {
		return reachable
	}
	return backends
}

func sslPolicyRank(p string) int {
	switch p {
	case "Mozilla-Old":
		return 1
	case "Mozilla-Intermediate":
		return 2
	case "Mozilla-Modern":
		return 3
	default:
		return 2
	}
}

func strictestSSLPolicy(s Settings, host string, backends []backend) string {
	floor := s.MinSSLPolicy
	if floor == "" {
		floor = "Mozilla-Intermediate"
	}
	best := ""
	for _, b := range backends {
		p := envOr(b.env, "SSL_POLICY", s.SSLPolicy)
		if sslPolicyRank(p) < sslPolicyRank(floor) {
			warn("container SSL_POLICY is weaker than MIN_SSL_POLICY, using MIN_SSL_POLICY", "container", b.ctr.ShortName(), "host", host, "requested", p, "min", floor)
			p = floor
		}
		if best == "" {
			best = p
		} else if p != best {
			if sslPolicyRank(p) > sslPolicyRank(best) {
				warn("containers disagree on SSL_POLICY, using the stricter policy", "host", host, "chosen", p, "other", best)
				best = p
			} else {
				warn("containers disagree on SSL_POLICY, using the stricter policy", "host", host, "chosen", best, "other", p)
			}
		}
	}
	return best
}

func httpsMethodRank(m string) int {
	switch m {
	case "nohttps":
		return 1
	case "noredirect":
		return 2
	case "redirect":
		return 3
	case "nohttp":
		return 4
	default:
		return 3
	}
}

func strictestHTTPSMethod(s Settings, host string, backends []backend) string {
	best := ""
	for _, b := range backends {
		m := httpsMethod(envOr(b.env, "HTTPS_METHOD", s.HTTPSMethod))
		if best == "" {
			best = m
		} else if m != best {
			if httpsMethodRank(m) > httpsMethodRank(best) {
				warn("containers disagree on HTTPS_METHOD, using the stricter setting", "host", host, "chosen", m, "other", best)
				best = m
			} else {
				warn("containers disagree on HTTPS_METHOD, using the stricter setting", "host", host, "chosen", best, "other", m)
			}
		}
	}
	return best
}

func enableHTTPOnMissingCert(s Settings, backends []backend) bool {
	for _, b := range backends {
		if !parseBool(b.env, "ENABLE_HTTP_ON_MISSING_CERT", s.EnableHTTPOnMissingCert) {
			return false
		}
	}
	return true
}

func hostHSTS(s Settings, host string, backends []backend) string {
	chosen := ""
	sawOff := false
	for _, b := range backends {
		h := envOr(b.env, "HSTS", s.HSTS)
		if h == "off" {
			sawOff = true
			continue
		}
		if chosen == "" {
			chosen = h
		} else if h != chosen {
			warn("containers disagree on HSTS, keeping first enabled value", "host", host, "chosen", chosen, "other", h)
		}
	}
	if chosen == "" {
		return "off"
	}
	if sawOff {
		warn("containers disagree on HSTS, keeping HSTS enabled", "host", host, "chosen", chosen)
	}
	return chosen
}

func hostCertName(host string, backends []backend) string {
	chosen := ""
	for _, b := range backends {
		c := b.env["CERT_NAME"]
		if c == "" {
			continue
		}
		if chosen == "" {
			chosen = c
		} else if c != chosen {
			warn("containers disagree on CERT_NAME, using first", "host", host, "chosen", chosen, "other", c)
		}
	}
	return chosen
}

// selectClientCA finds the client CA certificate and optional CRL for vh:
// <host>.ca.crt, then <cert>.ca.crt, then default.ca.crt.
func selectClientCA(fs FS, vh *VHost) (ca, crl string) {
	if p := vh.hostFile(fs, CertDir, ".ca.crt"); p != "" {
		ca = p
	} else if vh.Cert != "" && fs.Exists(CertDir+"/"+vh.Cert+".ca.crt") {
		ca = CertDir + "/" + vh.Cert + ".ca.crt"
	} else if fs.Exists(CertDir + "/default.ca.crt") {
		ca = CertDir + "/default.ca.crt"
	}
	if ca != "" {
		if p := strings.TrimSuffix(ca, ".ca.crt") + ".crl.pem"; fs.Exists(p) {
			crl = p
		}
	}
	return ca, crl
}

func verifyClientRank(v string) int {
	switch v {
	case "off":
		return 1
	case "optional_no_ca":
		return 2
	case "optional":
		return 3
	case "on":
		return 4
	default:
		return 0
	}
}

func strictestVerifyClient(s Settings, host string, hasCA bool, backends []backend) string {
	def := s.SSLVerifyClient
	if def == "" && hasCA {
		def = "on"
	}
	floor := s.SSLVerifyClient
	best := ""
	for _, b := range backends {
		v := envOr(b.env, "SSL_VERIFY_CLIENT", def)
		if floor != "" && verifyClientRank(v) < verifyClientRank(floor) {
			warn("container SSL_VERIFY_CLIENT is weaker than proxy setting, keeping proxy setting",
				"container", b.ctr.ShortName(), "host", host, "requested", v, "proxy", floor)
			v = floor
		}
		if best == "" {
			best = v
		} else if v != best {
			if verifyClientRank(v) > verifyClientRank(best) {
				warn("containers disagree on SSL_VERIFY_CLIENT, using the stricter setting", "host", host, "chosen", v, "other", best)
				best = v
			} else {
				warn("containers disagree on SSL_VERIFY_CLIENT, using the stricter setting", "host", host, "chosen", best, "other", v)
			}
		}
	}
	return best
}

func hostVerifyDepth(s Settings, backends []backend) string {
	for _, b := range backends {
		if v := strings.TrimSpace(b.env["SSL_VERIFY_DEPTH"]); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				return strconv.Itoa(n)
			}
		}
	}
	return s.SSLVerifyDepth
}

// internalOnly reports whether a location is limited to internal clients
// (NETWORK_ACCESS=internal). It fails closed: one of the containers behind
// the location asking for it is enough, and a value that is neither
// "internal" nor "external" restricts as well, so that a typo cannot publish
// a service that was meant to stay internal.
func internalOnly(host string, backends []backend) bool {
	internal := false
	for _, b := range backends {
		switch v := strings.ToLower(strings.TrimSpace(b.env["NETWORK_ACCESS"])); v {
		case "", "external":
		case "internal":
			internal = true
		default:
			warn("unknown NETWORK_ACCESS, treating it as internal", "container", b.ctr.ShortName(), "host", host, "value", v)
			internal = true
		}
	}
	return internal
}

// selectCert implements upstream's certificate selection: CERT_NAME, exact
// host, then parent domain (one level only).
func selectCert(fs FS, host, certName string) string {
	if certName != "" {
		if certUsable(fs, certName) {
			return certName
		}
		return ""
	}
	// As for vhost.d and htpasswd, the lower-case spelling is tried as well.
	for _, h := range fileKeys(host) {
		if certUsable(fs, h) {
			return h
		}
	}
	for _, h := range fileKeys(host) {
		if _, parent, ok := strings.Cut(h, "."); ok && strings.Contains(parent, ".") && certUsable(fs, parent) {
			return parent
		}
	}
	return ""
}

func certUsable(fs FS, name string) bool {
	return fs.Exists(CertDir+"/"+name+".crt") && fs.Exists(CertDir+"/"+name+".key")
}

// address picks the ip:port nginx should use to reach ctr.
func address(ctr *docker.Container, env map[string]string, all []*docker.Container, self *docker.Container, selfNets map[string]bool, selfHost, preferV6 bool) string {
	port := virtualPort(ctr, env)

	// A container that joined another container's network namespace
	// (network_mode "container:<id>", which is what Compose turns
	// "service:<name>" into) has no networks of its own. It is reached
	// through the container that owns the namespace.
	netCtr := ctr
	if ref, ok := strings.CutPrefix(ctr.HostConfig.NetworkMode, "container:"); ok {
		if self != nil && isContainer(self, ref) {
			return net.JoinHostPort("127.0.0.1", port)
		}
		netCtr = nil
		for _, c := range all {
			if isContainer(c, ref) {
				netCtr = c
			}
		}
		if netCtr == nil {
			return ""
		}
	}

	if netCtr.HostConfig.NetworkMode == "host" {
		if self == nil || selfHost {
			return net.JoinHostPort("127.0.0.1", port)
		}
		// Reach the host through the gateway of one of our own networks.
		for _, name := range sortedKeys(self.NetworkSettings.Networks) {
			if gw := self.NetworkSettings.Networks[name].Gateway; gw != "" {
				return net.JoinHostPort(gw, port)
			}
		}
		return ""
	}

	for _, name := range sortedKeys(netCtr.NetworkSettings.Networks) {
		if self != nil && !selfHost && !selfNets[name] {
			continue
		}
		ep := netCtr.NetworkSettings.Networks[name]
		ip := ep.IPAddress
		if (preferV6 && ep.GlobalIPv6Address != "") || ip == "" {
			ip = ep.GlobalIPv6Address
		}
		if ip != "" {
			return net.JoinHostPort(ip, port)
		}
	}
	return ""
}

// virtualPort returns the port the container is proxied to: VIRTUAL_PORT,
// else its only exposed TCP port, else 80.
func virtualPort(ctr *docker.Container, env map[string]string) string {
	// Render the parsed number, not the raw value: validateContainer accepts
	// surrounding whitespace and a sign, which nginx does not.
	if n, err := strconv.Atoi(strings.TrimSpace(env["VIRTUAL_PORT"])); err == nil {
		return strconv.Itoa(n)
	}
	var tcpPorts []string
	for p := range ctr.Config.ExposedPorts {
		portStr, proto, _ := strings.Cut(p, "/")
		if proto != "" && !strings.EqualFold(proto, "tcp") {
			continue
		}
		if n, err := strconv.Atoi(portStr); err == nil && n >= 1 && n <= 65535 {
			tcpPorts = append(tcpPorts, strconv.Itoa(n))
		}
	}
	if len(tcpPorts) == 1 {
		return tcpPorts[0]
	}
	return "80"
}

// isContainer reports whether ref, the part after "container:" in a network
// mode, names c.
func isContainer(c *docker.Container, ref string) bool {
	return c.ID == ref || c.ShortName() == ref
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}

func splitList(s string) []string {
	var out []string
	for part := range strings.SplitSeq(s, ",") {
		if p := strings.TrimSpace(part); p != "" && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

func envOr(env map[string]string, key, def string) string {
	if v := strings.TrimSpace(env[key]); v != "" {
		return v
	}
	return def
}

func labelOr(ctr *docker.Container, name, def string) string {
	if v := strings.TrimSpace(ctr.Config.Labels[labelPrefix+name]); v != "" {
		return v
	}
	return def
}

func labelBool(ctr *docker.Container, name string, def bool) bool {
	v := ctr.Config.Labels[labelPrefix+name]
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return def
	}
	return b
}

var (
	domainRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	emailRe  = regexp.MustCompile(`^[A-Za-z0-9.!#$%&'*+/=?^_` + "`" + `{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$`)
	// plainHostRe is what a server name that is not a regular expression is
	// made of: host name characters and the "*" of a wildcard name.
	plainHostRe = regexp.MustCompile(`^[A-Za-z0-9._*-]+$`)
	// namedCaptureRe finds a named group, (?<name>...) or (?P<name>...), but
	// not the lookbehinds (?<=...) and (?<!...).
	namedCaptureRe    = regexp.MustCompile(`\(\?P?<[^=!]`)
	pathRe            = regexp.MustCompile(`^(/[A-Za-z0-9._~%/:@!&=+,-]*)?$`)
	generatedRe       = regexp.MustCompile(`(?i)(^|-)[0-9a-f]{40}$`)
	loadBalanceRe     = regexp.MustCompile(`^(least_conn|ip_hash|random(\s+two(\s+least_conn)?)?|hash\s+[^\s;{}'"#\\]+(\s+consistent)?)\s*;$`)
	sslPolicies       = []string{"", "Mozilla-Modern", "Mozilla-Intermediate", "Mozilla-Old"}
	verifyClientModes = []string{"", "on", "off", "optional", "optional_no_ca"}
	protos            = []string{"", "http", "https", "uwsgi", "fastcgi", "grpc", "grpcs"}
)

// ValidDomain reports whether d is a plain DNS name, safe to use as a file name.
func ValidDomain(d string) bool { return len(d) <= maxHostLen && domainRe.MatchString(d) }

// validEmail reports whether s is a plain email address safe for ACME contact registration.
func validEmail(s string) bool { return len(s) <= 254 && emailRe.MatchString(s) }

// validateContainer checks every container-supplied value that reaches the
// nginx config or the filesystem. Containers are not trusted to write nginx
// directives, so values outside a strict format reject the whole container.
func validateContainer(env, labels map[string]string) error {
	if len(splitList(env["VIRTUAL_HOST"])) > maxHostsPerContainer {
		return fmt.Errorf("VIRTUAL_HOST has more than %d entries", maxHostsPerContainer)
	}
	if len(splitList(env["LETSENCRYPT_HOST"])) > maxACMEHostsPerContainer {
		return fmt.Errorf("LETSENCRYPT_HOST has more than %d entries", maxACMEHostsPerContainer)
	}
	if v := strings.TrimSpace(env["LETSENCRYPT_EMAIL"]); v != "" && !validEmail(v) {
		return fmt.Errorf("LETSENCRYPT_EMAIL is not a valid email address, got %q", v)
	}
	if !safeMatcher(env["VIRTUAL_PATH"]) {
		return fmt.Errorf("VIRTUAL_PATH contains characters that are not allowed, or a named capture")
	}
	// VIRTUAL_DEST is appended to the upstream name in proxy_pass: anything
	// but a path would change the host nginx connects to (".evil.test/").
	// "$" is refused in both, as nginx expands variables there.
	if !pathRe.MatchString(env["VIRTUAL_DEST"]) {
		return fmt.Errorf("VIRTUAL_DEST must be empty or a path starting with \"/\", got %q", env["VIRTUAL_DEST"])
	}
	if !pathRe.MatchString(env["VIRTUAL_ROOT"]) {
		return fmt.Errorf("VIRTUAL_ROOT must be empty or an absolute path, got %q", env["VIRTUAL_ROOT"])
	}
	for _, k := range []string{"VIRTUAL_PORT", "EXTERNAL_HTTPS_PORT", "EXTERNAL_HTTP_PORT"} {
		if v := strings.TrimSpace(env[k]); v != "" {
			if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("%s must be a port number, got %q", k, v)
			}
		}
	}
	if v := strings.TrimSpace(env["VIRTUAL_PROTO"]); !slices.Contains(protos, v) {
		return fmt.Errorf("unknown VIRTUAL_PROTO %q", v)
	}
	if v := strings.TrimSpace(env["SSL_POLICY"]); !slices.Contains(sslPolicies, v) {
		return fmt.Errorf("unsupported SSL_POLICY %q", v)
	}
	if v := strings.TrimSpace(env["SSL_VERIFY_CLIENT"]); !slices.Contains(verifyClientModes, v) {
		return fmt.Errorf("unsupported SSL_VERIFY_CLIENT %q", v)
	}
	if v := strings.TrimSpace(env["SSL_VERIFY_DEPTH"]); v != "" {
		if n, err := strconv.Atoi(v); err != nil || n < 1 || n > 10 {
			return fmt.Errorf("SSL_VERIFY_DEPTH must be an integer between 1 and 10, got %q", v)
		}
	}
	if v := strings.TrimSpace(env["SERVER_TOKENS"]); !slices.Contains([]string{"", "on", "off", "build"}, v) {
		return fmt.Errorf("SERVER_TOKENS must be on, off or build, got %q", v)
	}
	if strings.ContainsAny(env["HSTS"], "\"\\$\r\n{}#") {
		return fmt.Errorf("HSTS contains characters that are not allowed")
	}
	// "$" is refused as nginx expands variables in ssl_certificate.
	if v := env["CERT_NAME"]; v != "" && (!safeToken(v) || strings.ContainsAny(v, "/$") || strings.Contains(v, "..")) {
		return fmt.Errorf("CERT_NAME must be a plain file name, got %q", v)
	}
	if v := strings.TrimSpace(labels[labelPrefix+"non-get-redirect"]); !slices.Contains([]string{"", "301", "302", "307", "308"}, v) {
		return fmt.Errorf("non-get-redirect label must be 301, 302, 307 or 308, got %q", v)
	}
	if v := strings.TrimSpace(labels[labelPrefix+"loadbalance"]); v != "" && !loadBalanceRe.MatchString(v) {
		return fmt.Errorf("loadbalance label %q is not a supported directive", v)
	}
	return nil
}

// safeToken reports whether s can be placed in the nginx config without
// changing its structure. Values come from container environments, which
// should never be able to inject directives. A backslash is refused because
// nginx reads it as an escape: at the end of a value it would swallow the
// ";" that closes the directive.
func safeToken(s string) bool {
	return !strings.ContainsAny(s, " \t\r\n;{}'\"#\\")
}

// safeMatcher is safeToken for server names and locations, which may be
// nginx regular expressions (a leading "~"). Those need backslashes, so
// there one is only refused as the last character.
//
// Named captures are refused in them: a named group defines an nginx
// variable for the whole configuration, replacing a map, geo or set variable
// of the same name. A container could use that to empty a variable another
// host's access rule or forwarded header depends on.
func safeMatcher(s string) bool {
	if len(s) > maxMatcherLen || strings.HasPrefix(s, "@") {
		return false
	}
	if !strings.HasPrefix(s, "~") {
		return safeToken(s)
	}
	return !strings.ContainsAny(s, " \t\r\n;{}'\"#") && !strings.HasSuffix(s, `\`) && !namedCaptureRe.MatchString(s)
}

// safeHost reports whether a VIRTUAL_HOST entry can be used as a server
// name. A plain or wildcard name is held to host name characters, because
// it also names the upstream and the host's files: nginx expands variables
// in proxy_pass, so "$http_x" as a host would let the client choose where
// the proxy connects to, and "?" or "[" would turn an include into a glob.
func safeHost(h string) bool {
	if strings.HasPrefix(h, "~") {
		return safeMatcher(h) && !strings.Contains(h, "/")
	}
	// "." and ".." are directories when used as a file name.
	return len(h) <= maxHostLen && plainHostRe.MatchString(h) && strings.Trim(h, ".") != ""
}

// hostKey is the name nginx sees for host: server and upstream names are
// matched without regard to case. Regular expressions are kept as they are.
func hostKey(h string) string {
	if strings.HasPrefix(h, "~") {
		return h
	}
	return strings.ToLower(h)
}

// reservedHost reports whether h has the shape of a generated upstream name
// (a SHA-1, or a host followed by "-" and the SHA-1 of a path). Such a host
// would get the same upstream name as another host and path, and the
// duplicate upstream would make nginx reject the whole configuration.
func reservedHost(h string) bool {
	return !strings.HasPrefix(h, "~") && generatedRe.MatchString(h)
}

func sha1hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}
