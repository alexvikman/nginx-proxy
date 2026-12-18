package proxy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/alexvikman/nginx-proxy/internal/docker"
)

type fakeFS map[string]bool

func (f fakeFS) Exists(p string) bool { return f[p] }

func ctr(name string, env map[string]string, labels map[string]string, nets map[string]string, exposed ...string) *docker.Container {
	c := &docker.Container{ID: name + "-id", Name: "/" + name}
	for k, v := range env {
		c.Config.Env = append(c.Config.Env, k+"="+v)
	}
	c.Config.Labels = labels
	c.Config.ExposedPorts = map[string]struct{}{}
	for _, p := range exposed {
		c.Config.ExposedPorts[p] = struct{}{}
	}
	c.State.Running = true
	c.NetworkSettings.Networks = map[string]docker.Endpoint{}
	for n, ip := range nets {
		c.NetworkSettings.Networks[n] = docker.Endpoint{IPAddress: ip}
	}
	return c
}

func defaults() Settings {
	s, err := SettingsFromEnv(map[string]string{})
	if err != nil {
		panic(err)
	}
	return s
}

func render(t *testing.T, cfg *Config) string {
	t.Helper()
	out, err := Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestPortSelection(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	cases := []struct {
		name string
		c    *docker.Container
		want string
	}{
		{"virtual port wins", ctr("a", map[string]string{"VIRTUAL_HOST": "a.test", "VIRTUAL_PORT": "9000"}, nil, map[string]string{"web": "172.20.0.3"}, "8080/tcp"), "172.20.0.3:9000"},
		{"single exposed port", ctr("b", map[string]string{"VIRTUAL_HOST": "b.test"}, nil, map[string]string{"web": "172.20.0.4"}, "8080/tcp"), "172.20.0.4:8080"},
		{"several exposed ports default to 80", ctr("c", map[string]string{"VIRTUAL_HOST": "c.test"}, nil, map[string]string{"web": "172.20.0.5"}, "8080/tcp", "9090/tcp"), "172.20.0.5:80"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Build(defaults(), []*docker.Container{self, tc.c}, self, fakeFS{})
			if got := cfg.Upstreams[0].Servers; len(got) != 1 || got[0] != tc.want {
				t.Fatalf("servers = %v, want [%s]", got, tc.want)
			}
		})
	}
}

func TestOnlySharedNetworksAreUsed(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"front": "172.20.0.2"})
	other := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, nil, map[string]string{"back": "172.30.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, other}, self, fakeFS{})
	if len(cfg.Upstreams[0].Servers) != 0 {
		t.Fatalf("expected no reachable servers, got %v", cfg.Upstreams[0].Servers)
	}
	if !strings.Contains(render(t, cfg), "server 127.0.0.1 down;") {
		t.Fatal("empty upstream must contain a down placeholder")
	}
}

func TestLoadBalancingAndKeepalive(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	env := map[string]string{"VIRTUAL_HOST": "app.test"}
	a := ctr("app-1", env, map[string]string{labelPrefix + "loadbalance": "least_conn;"}, map[string]string{"web": "172.20.0.3"})
	b := ctr("app-2", env, nil, map[string]string{"web": "172.20.0.4"})
	cfg := Build(defaults(), []*docker.Container{b, a, self}, self, fakeFS{})
	up := cfg.Upstreams[0]
	if len(up.Servers) != 2 || up.Keepalive != "4" || up.LoadBalance != "least_conn;" {
		t.Fatalf("unexpected upstream %+v", up)
	}
}

func TestCertificateSelection(t *testing.T) {
	fs := fakeFS{
		CertDir + "/exact.test.crt": true, CertDir + "/exact.test.key": true,
		CertDir + "/parent.test.crt": true, CertDir + "/parent.test.key": true,
		CertDir + "/shared.crt": true, CertDir + "/shared.key": true,
		CertDir + "/nokey.test.crt": true,
	}
	cases := map[string]struct {
		host, certName, want string
	}{
		"exact":             {"exact.test", "", "exact.test"},
		"parent":            {"sub.parent.test", "", "parent.test"},
		"only one level up": {"a.sub.parent.test", "", ""},
		"CERT_NAME":         {"other.test", "shared", "shared"},
		"bad CERT_NAME":     {"exact.test", "missing", ""},
		"missing key":       {"nokey.test", "", ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			if got := selectCert(fs, tc.host, tc.certName); got != tc.want {
				t.Fatalf("selectCert(%q, %q) = %q, want %q", tc.host, tc.certName, got, tc.want)
			}
		})
	}
}

func TestHTTPSMethods(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/app.test.crt": true, CertDir + "/app.test.key": true}
	cases := []struct {
		method, cert                string
		http, https, redirect, hsts bool
	}{
		{"redirect", "app.test", true, true, true, true},
		{"noredirect", "app.test", true, true, false, false},
		{"nohttp", "app.test", false, true, false, true},
		{"nohttps", "app.test", true, false, false, true},
		// No certificate: HTTP is forced on, as upstream does.
		{"redirect", "", true, true, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.method+"/"+tc.cert, func(t *testing.T) {
			host := "app.test"
			if tc.cert == "" {
				host = "nocert.test"
			}
			c := ctr("app", map[string]string{"VIRTUAL_HOST": host, "HTTPS_METHOD": tc.method}, nil, map[string]string{"web": "172.20.0.3"})
			vh := Build(defaults(), []*docker.Container{self, c}, self, fs).VHosts[0]
			if vh.ServeHTTP != tc.http || vh.ServeHTTPS != tc.https || vh.Redirect != tc.redirect || (vh.HSTS != "") != tc.hsts {
				t.Fatalf("got http=%v https=%v redirect=%v hsts=%q", vh.ServeHTTP, vh.ServeHTTPS, vh.Redirect, vh.HSTS)
			}
		})
	}
}

func TestPathsAndDest(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	api := ctr("api", map[string]string{"VIRTUAL_HOST": "site.test", "VIRTUAL_PATH": "/api/", "VIRTUAL_DEST": "/"}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, api}, self, fakeFS{})
	out := render(t, cfg)
	for _, want := range []string{
		"location /api/ {",
		"proxy_pass http://site.test-" + sha1hex("/api/") + "/;",
		"return 404;", // DEFAULT_ROOT for the missing "/" location
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config is missing %q", want)
		}
	}
}

func TestUnsafeValuesAreRejected(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	evil := ctr("evil", map[string]string{"VIRTUAL_HOST": "a.test; include /etc/passwd"}, nil, map[string]string{"web": "172.20.0.3"})
	evilPath := ctr("evil2", map[string]string{"VIRTUAL_HOST": "b.test", "VIRTUAL_PATH": "/ { return 200; }"}, nil, map[string]string{"web": "172.20.0.4"})
	cfg := Build(defaults(), []*docker.Container{self, evil, evilPath}, self, fakeFS{})
	if len(cfg.VHosts) != 0 {
		t.Fatalf("unsafe containers must be ignored, got %d vhosts", len(cfg.VHosts))
	}
}

func TestVhostIncludesAndAuth(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "*.wild.test"}, nil, map[string]string{"web": "172.20.0.3"})
	fs := fakeFS{
		VhostDir + "/*.wild.test":          true,
		VhostDir + "/*.wild.test_location": true,
		HtpasswdDir + "/*.wild.test":       true,
	}
	out := render(t, Build(defaults(), []*docker.Container{self, c}, self, fs))
	for _, want := range []string{
		`include /etc/nginx/vhost.d/\*.wild.test;`,
		`include /etc/nginx/vhost.d/\*.wild.test_location;`,
		`auth_basic_user_file /etc/nginx/htpasswd/*.wild.test;`,
		"upstream " + sha1hex("*.wild.test") + " {",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config is missing %q", want)
		}
	}
}

func TestACMERequests(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{
		"VIRTUAL_HOST": "app.test", "LETSENCRYPT_HOST": "app.test, *.app.test", "LETSENCRYPT_EMAIL": "ops@app.test",
	}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
	if len(cfg.ACME) != 1 || cfg.ACME[0].Domain != "app.test" || cfg.ACME[0].Email != "ops@app.test" || cfg.ACME[0].DirectoryURL != LetsEncryptProduction {
		t.Fatalf("unexpected ACME requests %+v", cfg.ACME)
	}
	// The HTTP server must answer challenges while there is no certificate yet.
	if out := render(t, cfg); !strings.Contains(out, "location ^~ /.well-known/acme-challenge/") {
		t.Fatal("missing ACME challenge location")
	}
}

func TestDefaultHost(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, nil, map[string]string{"web": "172.20.0.3"})
	s := defaults()
	s.DefaultHost = "app.test"
	out := render(t, Build(s, []*docker.Container{self, c}, self, fakeFS{}))
	if strings.Contains(out, "server_name _;\n    listen 80 default_server;") {
		t.Fatal("fallback HTTP server must not be generated when DEFAULT_HOST is served")
	}
	if !strings.Contains(out, "server_name app.test;\n    listen 80 default_server;") {
		t.Fatal("DEFAULT_HOST must be the default_server")
	}
}

func TestContainerValuesAreValidated(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	base := func(extra map[string]string, labels map[string]string) *docker.Container {
		env := map[string]string{"VIRTUAL_HOST": "app.test"}
		for k, v := range extra {
			env[k] = v
		}
		return ctr("app", env, labels, map[string]string{"web": "172.20.0.3"})
	}
	rejected := map[string]*docker.Container{
		"SERVER_TOKENS directive":    base(map[string]string{"SERVER_TOKENS": "off; include /etc/passwd"}, nil),
		"SERVER_TOKENS unknown":      base(map[string]string{"SERVER_TOKENS": "maybe"}, nil),
		"EXTERNAL_HTTPS_PORT text":   base(map[string]string{"EXTERNAL_HTTPS_PORT": "443$request_uri"}, nil),
		"VIRTUAL_PORT text":          base(map[string]string{"VIRTUAL_PORT": "80abc"}, nil),
		"VIRTUAL_ROOT directive":     base(map[string]string{"VIRTUAL_ROOT": "/www; autoindex on"}, nil),
		"SSL_POLICY unknown":         base(map[string]string{"SSL_POLICY": "AWS-2015-05"}, nil),
		"HSTS quote":                 base(map[string]string{"HSTS": `max-age=1"; return 200 "x`}, nil),
		"CERT_NAME traversal":        base(map[string]string{"CERT_NAME": "../../etc/ssl/private/key"}, nil),
		"VIRTUAL_PROTO unknown":      base(map[string]string{"VIRTUAL_PROTO": "gopher"}, nil),
		"VIRTUAL_PATH backslash":     base(map[string]string{"VIRTUAL_PATH": `/x\`}, nil),
		"regex VIRTUAL_PATH escape":  base(map[string]string{"VIRTUAL_PATH": `~^/x\`}, nil),
		"VIRTUAL_DEST backslash":     base(map[string]string{"VIRTUAL_DEST": `/\`}, nil),
		"VIRTUAL_ROOT backslash":     base(map[string]string{"VIRTUAL_ROOT": `/www\`}, nil),
		"VIRTUAL_DEST other host":    base(map[string]string{"VIRTUAL_DEST": ".evil.test/"}, nil),
		"VIRTUAL_DEST port":          base(map[string]string{"VIRTUAL_DEST": ":8080/"}, nil),
		"VIRTUAL_DEST variable":      base(map[string]string{"VIRTUAL_DEST": "/$http_x_target"}, nil),
		"VIRTUAL_ROOT variable":      base(map[string]string{"VIRTUAL_ROOT": "/www/$http_host"}, nil),
		"VIRTUAL_ROOT relative":      base(map[string]string{"VIRTUAL_ROOT": "www"}, nil),
		"CERT_NAME variable":         base(map[string]string{"CERT_NAME": "$ssl_server_name"}, nil),
		"loadbalance directive":      base(nil, map[string]string{labelPrefix + "loadbalance": "least_conn; } server { listen 81;"}),
		"non-get-redirect directive": base(nil, map[string]string{labelPrefix + "non-get-redirect": "307 https://evil.test"}),
	}
	for name, c := range rejected {
		t.Run(name, func(t *testing.T) {
			if cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{}); len(cfg.VHosts) != 0 {
				t.Fatal("container should have been rejected")
			}
		})
	}

	accepted := base(map[string]string{
		"HSTS": "max-age=31536000; includeSubDomains; preload", "SERVER_TOKENS": "build",
		"SSL_POLICY": "Mozilla-Modern", "EXTERNAL_HTTPS_PORT": "8443", "CERT_NAME": "shared",
		"VIRTUAL_DEST": "/app/", "VIRTUAL_ROOT": "/var/www/public",
	}, map[string]string{labelPrefix + "loadbalance": "hash $remote_addr consistent;", labelPrefix + "non-get-redirect": "308"})
	if cfg := Build(defaults(), []*docker.Container{self, accepted}, self, fakeFS{}); len(cfg.VHosts) != 1 {
		t.Fatal("valid container was rejected")
	}
}

func TestACMEDomainsMustBePlainNames(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{
		"VIRTUAL_HOST": "app.test", "LETSENCRYPT_HOST": "../../etc/evil,app.test,bad_name.test,x/y.test",
	}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
	if len(cfg.ACME) != 1 || cfg.ACME[0].Domain != "app.test" {
		t.Fatalf("only app.test should be requested, got %+v", cfg.ACME)
	}
}

func TestBackslashOnlyInRegexHosts(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	// A trailing backslash would escape the ";" after server_name.
	c := ctr("app", map[string]string{"VIRTUAL_HOST": `evil.test\,~^re\.test$,~^bad\`}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
	if len(cfg.VHosts) != 1 || cfg.VHosts[0].Host != `~^re\.test$` {
		t.Fatalf("got %+v", cfg.VHosts)
	}
}

func TestVirtualPortIsNormalized(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	for _, port := range []string{" 8080", "8080 ", "+8080", "08080"} {
		c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PORT": port}, nil, map[string]string{"web": "172.20.0.3"})
		cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
		if got := cfg.Upstreams[0].Servers; len(got) != 1 || got[0] != "172.20.0.3:8080" {
			t.Errorf("VIRTUAL_PORT=%q: servers = %v, want [172.20.0.3:8080]", port, got)
		}
	}
}

func TestSharedNetworkNamespace(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	vpn := ctr("vpn", nil, nil, map[string]string{"web": "172.20.0.3"})
	cases := map[string]struct {
		mode string
		want []string
	}{
		"other container":   {"container:vpn-id", []string{"172.20.0.3:8080"}},
		"the proxy itself":  {"container:proxy-id", []string{"127.0.0.1:8080"}},
		"unknown container": {"container:gone-id", nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			// Like the real thing, the container has no networks of its own.
			app := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PORT": "8080"}, nil, nil)
			app.HostConfig.NetworkMode = tc.mode
			cfg := Build(defaults(), []*docker.Container{self, vpn, app}, self, fakeFS{})
			if got := cfg.Upstreams[0].Servers; !slices.Equal(got, tc.want) {
				t.Fatalf("servers = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestTrustDefaultCertLabel(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/default.crt": true, CertDir + "/default.key": true}
	label := func(v string) map[string]string { return map[string]string{labelPrefix + "trust-default-cert": v} }
	cases := map[string]struct {
		proxy  bool
		labels map[string]string
		want   string
	}{
		"proxy on":             {true, nil, "default"},
		"proxy on, label off":  {true, label("false"), ""},
		"proxy off":            {false, nil, ""},
		"proxy off, label on":  {false, label("true"), "default"},
		"proxy off, label off": {false, label("false"), ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := defaults()
			s.TrustDefaultCert = tc.proxy
			c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, tc.labels, map[string]string{"web": "172.20.0.3"})
			cfg := Build(s, []*docker.Container{self, c}, self, fs)
			if got := cfg.VHosts[0].Cert; got != tc.want {
				t.Fatalf("cert = %q, want %q", got, tc.want)
			}
			// The fallback server for unknown hosts follows the proxy setting only.
			if cfg.DefaultCert != tc.proxy {
				t.Fatalf("DefaultCert = %v, want %v", cfg.DefaultCert, tc.proxy)
			}
		})
	}
}

func TestInternalAllowListIsTracked(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	for access, want := range map[string]bool{"internal": true, "": false} {
		c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "NETWORK_ACCESS": access}, nil, map[string]string{"web": "172.20.0.3"})
		files := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{}).Files()
		if got := slices.Contains(files, NetworkInternalConf); got != want {
			t.Errorf("NETWORK_ACCESS=%q: tracked = %v, want %v", access, got, want)
		}
	}
}

func TestIsolate(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	containers := []*docker.Container{self}
	for _, h := range []string{"a.test", "bad1.test", "c.test", "d.test", "bad2.test", "f.test", "g.test"} {
		containers = append(containers, ctr(h, map[string]string{"VIRTUAL_HOST": h, "VIRTUAL_PATH": "/api/"}, nil, map[string]string{"web": "172.20.0.3"}))
	}
	s := defaults()
	s.DefaultHost = "bad1.test"
	cfg := Build(s, containers, self, fakeFS{})

	checks := 0
	check := func(c *Config) error {
		checks++
		if len(c.Upstreams) != len(c.VHosts) {
			t.Fatalf("%d upstreams for %d vhosts", len(c.Upstreams), len(c.VHosts))
		}
		for _, vh := range c.VHosts {
			if strings.HasPrefix(vh.Host, "bad") {
				return errors.New("rejected")
			}
		}
		return nil
	}
	bad := Isolate(cfg, check)
	slices.Sort(bad)
	if !slices.Equal(bad, []string{"bad1.test", "bad2.test"}) {
		t.Fatalf("isolated %v", bad)
	}
	if checks > 12 {
		t.Errorf("%d checks for 7 hosts, expected a bisection", checks)
	}

	if !cfg.DefaultHTTPSet {
		t.Fatal("test setup: DEFAULT_HOST should be served")
	}
	reduced := cfg.Without(bad)
	if len(reduced.VHosts) != 5 || check(reduced) != nil {
		t.Fatalf("reduced config still has %d vhosts", len(reduced.VHosts))
	}
	if reduced.DefaultHTTPSet || reduced.DefaultTLSSet {
		t.Fatal("fallback servers must return when the DEFAULT_HOST is left out")
	}
	if len(cfg.VHosts) != 7 {
		t.Fatal("Without must not modify the original config")
	}

	// Rejected even without any host: the cause is elsewhere.
	if got := Isolate(cfg, func(*Config) error { return errors.New("rejected") }); got != nil {
		t.Fatalf("isolated %v from a config that fails without hosts", got)
	}
}

func TestWarningsAreNotRepeated(t *testing.T) {
	var logged []string
	d := &dedupe{log: func(msg string, _ ...any) { logged = append(logged, msg) }}
	round := func(msgs ...string) {
		for _, m := range msgs {
			d.warn(m, "container", "app")
		}
		d.rotate()
	}
	round("a", "a") // logs a once
	round("a")      // still there: quiet
	round("a", "b") // logs b
	round()         // both gone
	round("a")      // back again: logs a
	if want := []string{"a", "b", "a"}; !slices.Equal(logged, want) {
		t.Fatalf("logged %v, want %v", logged, want)
	}
}

func TestHostsWithSlashesAreIgnored(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "../../etc/passwd,ok.test"}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
	if len(cfg.VHosts) != 1 || cfg.VHosts[0].Host != "ok.test" {
		t.Fatalf("got %+v", cfg.VHosts)
	}
}

func TestUpstreamNamesCannotCollide(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	victim := ctr("victim", map[string]string{"VIRTUAL_HOST": "a.test", "VIRTUAL_PATH": "/api"}, nil, map[string]string{"web": "172.20.0.3"})
	// Sorted before the victim, so nginx would blame the victim for the
	// duplicate upstream.
	clash := ctr("0-clash", map[string]string{"VIRTUAL_HOST": "a.test-" + sha1hex("/api") + "," + sha1hex("x.test")}, nil, map[string]string{"web": "172.20.0.4"})
	upper := ctr("0-upper", map[string]string{"VIRTUAL_HOST": "A.TEST", "VIRTUAL_PATH": "/api"}, nil, map[string]string{"web": "172.20.0.5"})
	for _, sha := range []bool{false, true} {
		s := defaults()
		s.SHA1UpstreamName = sha
		cfg := Build(s, []*docker.Container{self, clash, upper, victim}, self, fakeFS{})
		if len(cfg.VHosts) != 1 || len(cfg.Upstreams) != 1 {
			t.Fatalf("sha1=%v: want one host and one upstream, got %d hosts, %d upstreams", sha, len(cfg.VHosts), len(cfg.Upstreams))
		}
		// Hosts that differ only in case are the same host to nginx.
		if got := cfg.Upstreams[0].Servers; len(got) != 2 {
			t.Fatalf("sha1=%v: A.TEST and a.test should share an upstream, got %v", sha, got)
		}
	}
}

func TestACMERequestsAreScopedAndMerged(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	staging := ctr("0-staging", map[string]string{
		"VIRTUAL_HOST": "app.test", "LETSENCRYPT_HOST": "App.test,other.test", "LETSENCRYPT_TEST": "true",
	}, nil, map[string]string{"web": "172.20.0.3"})
	prod := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "LETSENCRYPT_HOST": "app.test"}, nil, map[string]string{"web": "172.20.0.4"})
	cfg := Build(defaults(), []*docker.Container{self, staging, prod}, self, fakeFS{})
	// other.test is not served by the container that asks for it, and the
	// proxy's own CA wins over LETSENCRYPT_TEST for a shared host.
	if len(cfg.ACME) != 1 || cfg.ACME[0].Domain != "app.test" || cfg.ACME[0].DirectoryURL != LetsEncryptProduction {
		t.Fatalf("unexpected ACME requests %+v", cfg.ACME)
	}
}

func TestPlainHostsAreHostNames(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	hosts := func(virtualHost string) []string {
		c := ctr("app", map[string]string{"VIRTUAL_HOST": virtualHost}, nil, map[string]string{"web": "172.20.0.3"})
		var got []string
		for _, vh := range Build(defaults(), []*docker.Container{self, c}, self, fakeFS{}).VHosts {
			got = append(got, vh.Host)
		}
		return got
	}
	// nginx expands variables in proxy_pass: as a host, and so as the name
	// of the upstream, "$http_x_t" would let a client pick the destination.
	for _, bad := range []string{"$http_x_t", "a.test$arg_u", "a?c.test", "[ab].test", "a.test:80", "a=b", "@named", ".", "..", "a(b).test", "a|b"} {
		if got := hosts(bad); len(got) != 0 {
			t.Errorf("VIRTUAL_HOST=%q was accepted as %v", bad, got)
		}
	}
	good := []string{"app.test", "*.wild.test", "www.wild.*", ".dot.test", "under_score.test", "UPPER.test", "10.0.0.1", "_"}
	if got := hosts(strings.Join(good, ",")); !slices.Equal(got, good) {
		t.Errorf("hosts = %v, want %v", got, good)
	}
}

func TestNamedCapturesAreRefused(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	build := func(env map[string]string) *Config {
		c := ctr("app", env, nil, map[string]string{"web": "172.20.0.3"})
		return Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})
	}
	// A named group defines an nginx variable for every host.
	for _, host := range []string{`~^(?<acl_ok>a)\.evil\.test$`, `~^(?P<proxy_x_forwarded_proto>https)\.evil\.test$`} {
		if cfg := build(map[string]string{"VIRTUAL_HOST": host}); len(cfg.VHosts) != 0 {
			t.Errorf("VIRTUAL_HOST=%q was accepted", host)
		}
	}
	if cfg := build(map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PATH": `~^/(?<http_upgrade>x)`}); len(cfg.VHosts) != 0 {
		t.Error("a named capture in VIRTUAL_PATH was accepted")
	}
	// Plain groups and lookbehinds define nothing.
	cfg := build(map[string]string{"VIRTUAL_HOST": `~^(www|app)\.re\.test$`, "VIRTUAL_PATH": `~^/(?<!x)(?<=/)(api|v1)/`})
	if len(cfg.VHosts) != 1 || len(cfg.VHosts[0].Locations) != 1 {
		t.Fatalf("a regex without named captures was rejected: %+v", cfg.VHosts)
	}
}

func TestNetworkAccessFailsClosed(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	internal := func(values ...string) bool {
		containers := []*docker.Container{self}
		for i, v := range values {
			env := map[string]string{"VIRTUAL_HOST": "app.test"}
			if v != "" {
				env["NETWORK_ACCESS"] = v
			}
			containers = append(containers, ctr("app-"+string(rune('a'+i)), env, nil, map[string]string{"web": "172.20.0.3"}))
		}
		return Build(defaults(), containers, self, fakeFS{}).VHosts[0].Locations[0].Internal
	}
	for _, v := range []string{"internal", "Internal", " internal ", "INTERNAL", "intenal", "private"} {
		if !internal(v) {
			t.Errorf("NETWORK_ACCESS=%q must restrict the location", v)
		}
	}
	for _, v := range []string{"", "external", "External"} {
		if internal(v) {
			t.Errorf("NETWORK_ACCESS=%q must not restrict the location", v)
		}
	}
	// The first container alone must not decide: one asking is enough.
	if !internal("", "internal") || !internal("internal", "") {
		t.Error("a location is internal as soon as one of its containers asks for it")
	}
}

func TestHostFilesIgnoreCase(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	// The operator protects app.test; the container announces App.Test,
	// which is the same host to nginx.
	fs := fakeFS{
		HtpasswdDir + "/app.test":       true,
		VhostDir + "/app.test":          true,
		VhostDir + "/app.test_location": true,
		CertDir + "/app.test.crt":       true, CertDir + "/app.test.key": true,
	}
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "App.Test"}, nil, map[string]string{"web": "172.20.0.3"})
	vh := Build(defaults(), []*docker.Container{self, c}, self, fs).VHosts[0]
	loc := vh.Locations[0]
	if loc.AuthFile != HtpasswdDir+"/app.test" {
		t.Errorf("basic auth was dropped: AuthFile = %q", loc.AuthFile)
	}
	if vh.Include != VhostDir+"/app.test" || loc.Include != VhostDir+"/app.test_location" {
		t.Errorf("includes were dropped: %q, %q", vh.Include, loc.Include)
	}
	if vh.Cert != "app.test" {
		t.Errorf("certificate was not found: %q", vh.Cert)
	}

	// The spelling the container used wins when both exist.
	fs[HtpasswdDir+"/App.Test"] = true
	vh = Build(defaults(), []*docker.Container{self, c}, self, fs).VHosts[0]
	if got := vh.Locations[0].AuthFile; got != HtpasswdDir+"/App.Test" {
		t.Errorf("AuthFile = %q", got)
	}
}

func TestAuthRealmHasNoRegex(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	path := `~^/admin/\d+$`
	fs := fakeFS{HtpasswdDir + "/app.test_" + sha1hex(path): true, HtpasswdDir + "/plain.test": true}
	re := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PATH": path}, nil, map[string]string{"web": "172.20.0.3"})
	plain := ctr("plain", map[string]string{"VIRTUAL_HOST": "plain.test"}, nil, map[string]string{"web": "172.20.0.4"})
	out := render(t, Build(defaults(), []*docker.Container{self, re, plain}, self, fs))
	// nginx expands variables in the realm; "$" before the closing quote is
	// an error that would take the host down.
	for _, want := range []string{`auth_basic "Restricted access";`, `auth_basic "Restricted plain.test";`} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config is missing %q", want)
		}
	}
}

func TestHTTPoxyIsMitigatedForCGIProtocols(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	for proto, want := range map[string]string{"fastcgi": `fastcgi_param HTTP_PROXY "";`, "uwsgi": `uwsgi_param HTTP_PROXY "";`, "http": `proxy_set_header Proxy "";`} {
		c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PROTO": proto}, nil, map[string]string{"web": "172.20.0.3"})
		if out := render(t, Build(defaults(), []*docker.Container{self, c}, self, fakeFS{})); !strings.Contains(out, want) {
			t.Errorf("VIRTUAL_PROTO=%s: rendered config is missing %q", proto, want)
		}
	}
}

func TestForwardedForFollowsDownstreamTrust(t *testing.T) {
	for trust, want := range map[bool]string{
		true:  "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
		false: "proxy_set_header X-Forwarded-For $remote_addr;",
	} {
		s := defaults()
		s.TrustDownstreamProxy = trust
		out := render(t, Build(s, nil, nil, fakeFS{}))
		if !strings.Contains(out, want) || strings.Count(out, "proxy_set_header X-Forwarded-For") != 1 {
			t.Errorf("TRUST_DOWNSTREAM_PROXY=%v: want exactly %q", trust, want)
		}
	}
}

func TestNumbersAreNormalized(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/app.test.crt": true, CertDir + "/app.test.key": true}
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "EXTERNAL_HTTPS_PORT": "+8443", "CERT_NAME": ""},
		map[string]string{labelPrefix + "keepalive": "+8"}, map[string]string{"web": "172.20.0.3"})
	out := render(t, Build(defaults(), []*docker.Container{self, c}, self, fs))
	for _, want := range []string{"return 301 https://$host:8443$request_uri;", "keepalive 8;"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config is missing %q", want)
		}
	}
}

func TestTrustDownstreamProxyDefaultsToFalse(t *testing.T) {
	s := defaults()
	if s.TrustDownstreamProxy {
		t.Fatal("TRUST_DOWNSTREAM_PROXY must default to false")
	}
	out := render(t, Build(s, nil, nil, fakeFS{}))
	if !strings.Contains(out, "proxy_set_header X-Forwarded-For $remote_addr;") {
		t.Fatal("default config must replace X-Forwarded-For with $remote_addr")
	}
	// Even when TRUST_DOWNSTREAM_PROXY=true, proto and port must be validated.
	s.TrustDownstreamProxy = true
	out = render(t, Build(s, nil, nil, fakeFS{}))
	for _, want := range []string{`"~^(https?)$" $1;`, `"~^([0-9]{1,5})$" $1;`} {
		if !strings.Contains(out, want) {
			t.Errorf("TRUST_DOWNSTREAM_PROXY=true config is missing %q", want)
		}
	}
}

func TestForwardedHeadersForNonHTTPProtocolsAndUpstreamTLS(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	s, err := SettingsFromEnv(map[string]string{
		"TRUST_DOWNSTREAM_PROXY": "false",
		"UPSTREAM_SSL_VERIFY":    "true",
		"UPSTREAM_SSL_CA":        "/etc/ssl/certs/custom-ca.pem",
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string][]string{
		"grpc": {
			"grpc_set_header X-Real-IP $remote_addr;",
			"grpc_set_header X-Forwarded-For $remote_addr;",
			"grpc_set_header X-Forwarded-Host $proxy_x_forwarded_host;",
			"grpc_set_header X-Forwarded-Proto $proxy_x_forwarded_proto;",
			"grpc_set_header X-Forwarded-Ssl $proxy_x_forwarded_ssl;",
			"grpc_set_header X-Forwarded-Port $proxy_x_forwarded_port;",
			"grpc_set_header X-Original-URI $request_uri;",
			`grpc_set_header Proxy "";`,
		},
		"grpcs": {
			"grpc_ssl_server_name on;",
			"grpc_ssl_verify on;",
			"grpc_ssl_trusted_certificate /etc/ssl/certs/custom-ca.pem;",
		},
		"https": {
			"proxy_ssl_server_name on;",
			"proxy_ssl_verify on;",
			"proxy_ssl_trusted_certificate /etc/ssl/certs/custom-ca.pem;",
		},
		"fastcgi": {
			`fastcgi_param HTTP_PROXY "";`,
			"fastcgi_param HTTP_X_REAL_IP $remote_addr;",
			"fastcgi_param HTTP_X_FORWARDED_FOR $remote_addr;",
			"fastcgi_param HTTP_X_FORWARDED_HOST $proxy_x_forwarded_host;",
			"fastcgi_param HTTP_X_FORWARDED_PROTO $proxy_x_forwarded_proto;",
			"fastcgi_param HTTP_X_FORWARDED_PORT $proxy_x_forwarded_port;",
			"fastcgi_param HTTP_X_ORIGINAL_URI $request_uri;",
		},
		"uwsgi": {
			`uwsgi_param HTTP_PROXY "";`,
			"uwsgi_param HTTP_X_REAL_IP $remote_addr;",
			"uwsgi_param HTTP_X_FORWARDED_FOR $remote_addr;",
			"uwsgi_param HTTP_X_FORWARDED_HOST $proxy_x_forwarded_host;",
			"uwsgi_param HTTP_X_FORWARDED_PROTO $proxy_x_forwarded_proto;",
			"uwsgi_param HTTP_X_FORWARDED_PORT $proxy_x_forwarded_port;",
			"uwsgi_param HTTP_X_ORIGINAL_URI $request_uri;",
		},
	}
	for proto, wants := range cases {
		t.Run(proto, func(t *testing.T) {
			c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PROTO": proto}, nil, map[string]string{"web": "172.20.0.3"})
			out := render(t, Build(s, []*docker.Container{self, c}, self, fakeFS{}))
			for _, w := range wants {
				if !strings.Contains(out, w) {
					t.Errorf("%s: rendered config is missing %q", proto, w)
				}
			}
		})
	}
}

func TestMultiContainerHostSettingsFailClosed(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/app.test.crt": true, CertDir + "/app.test.key": true}

	// Alphabetically first, unreachable container must not hijack TLS settings or ACME.
	unreachable := ctr("0-isolated", map[string]string{
		"VIRTUAL_HOST":                "app.test",
		"LETSENCRYPT_HOST":            "app.test",
		"HTTPS_METHOD":                "noredirect",
		"SSL_POLICY":                  "Mozilla-Old",
		"HSTS":                        "off",
		"ENABLE_HTTP_ON_MISSING_CERT": "true",
	}, nil, map[string]string{"other-net": "172.30.0.9"})

	// Reachable container with looser settings, sorts before strict container.
	api := ctr("api", map[string]string{
		"VIRTUAL_HOST": "app.test",
		"VIRTUAL_PATH": "/api/",
		"HTTPS_METHOD": "noredirect",
		"HSTS":         "off",
	}, nil, map[string]string{"web": "172.20.0.3"})

	// Reachable container with strict TLS settings.
	frontend := ctr("frontend", map[string]string{
		"VIRTUAL_HOST":                "app.test",
		"VIRTUAL_PATH":                "/",
		"HTTPS_METHOD":                "nohttp",
		"SSL_POLICY":                  "Mozilla-Modern",
		"HSTS":                        "max-age=63072000; includeSubDomains",
		"ENABLE_HTTP_ON_MISSING_CERT": "false",
	}, nil, map[string]string{"web": "172.20.0.4"})

	cfg := Build(defaults(), []*docker.Container{self, unreachable, api, frontend}, self, fs)
	if len(cfg.ACME) != 0 {
		t.Fatalf("unreachable container must not trigger ACME, got %+v", cfg.ACME)
	}
	vh := cfg.VHosts[0]
	if vh.ServeHTTP {
		t.Error("HTTPS_METHOD=nohttp from frontend must win over noredirect from api")
	}
	if vh.SSLPolicy != "Mozilla-Modern" {
		t.Errorf("SSLPolicy = %q, want Mozilla-Modern", vh.SSLPolicy)
	}
	if vh.HSTS != "max-age=63072000; includeSubDomains" {
		t.Errorf("HSTS = %q, want enabled HSTS from frontend", vh.HSTS)
	}
}

func TestMinSSLPolicyFloor(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	oldCtr := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "SSL_POLICY": "Mozilla-Old"}, nil, map[string]string{"web": "172.20.0.3"})

	// Default MIN_SSL_POLICY is Mozilla-Intermediate: container cannot downgrade to Mozilla-Old.
	cfg := Build(defaults(), []*docker.Container{self, oldCtr}, self, fakeFS{})
	if got := cfg.VHosts[0].SSLPolicy; got != "Mozilla-Intermediate" {
		t.Fatalf("SSLPolicy = %q, want Mozilla-Intermediate", got)
	}

	// Explicit MIN_SSL_POLICY=Mozilla-Modern enforces TLS 1.3 everywhere.
	s, err := SettingsFromEnv(map[string]string{"MIN_SSL_POLICY": "Mozilla-Modern"})
	if err != nil {
		t.Fatal(err)
	}
	cfg = Build(s, []*docker.Container{self, oldCtr}, self, fakeFS{})
	if got := cfg.VHosts[0].SSLPolicy; got != "Mozilla-Modern" {
		t.Fatalf("SSLPolicy = %q, want Mozilla-Modern", got)
	}

	if _, err := SettingsFromEnv(map[string]string{"MIN_SSL_POLICY": "invalid"}); err == nil {
		t.Fatal("invalid MIN_SSL_POLICY must return an error")
	}
}

func TestDefaultHostRedirectPreventsOpenRedirect(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/app.test.crt": true, CertDir + "/app.test.key": true}
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, nil, map[string]string{"web": "172.20.0.3"})
	s := defaults()
	s.DefaultHost = "app.test"
	out := render(t, Build(s, []*docker.Container{self, c}, self, fs))
	if !strings.Contains(out, "return 301 https://app.test$request_uri;") {
		t.Fatalf("DEFAULT_HOST redirect must use exact host, not $host:\n%s", out)
	}
	if strings.Contains(out, "return 301 https://$host$request_uri;") {
		t.Fatal("DEFAULT_HOST redirect must not reflect client $host")
	}
}

func TestLeadingDotHostUsesHostFiles(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{
		HtpasswdDir + "/app.test": true,
		VhostDir + "/app.test":    true,
	}
	c := ctr("app", map[string]string{"VIRTUAL_HOST": ".app.test"}, nil, map[string]string{"web": "172.20.0.3"})
	vh := Build(defaults(), []*docker.Container{self, c}, self, fs).VHosts[0]
	if vh.Locations[0].AuthFile != HtpasswdDir+"/app.test" {
		t.Errorf("leading-dot host bypassed basic auth: AuthFile = %q", vh.Locations[0].AuthFile)
	}
	if vh.Include != VhostDir+"/app.test" {
		t.Errorf("leading-dot host bypassed vhost.d include: Include = %q", vh.Include)
	}
}

func TestValidationLimitsNamedLocationsAndExposedPorts(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})

	// >100 VIRTUAL_HOST entries rejected.
	var many []string
	for i := range maxHostsPerContainer + 1 {
		many = append(many, fmt.Sprintf("h%d.test", i))
	}
	tooMany := ctr("many", map[string]string{"VIRTUAL_HOST": strings.Join(many, ",")}, nil, map[string]string{"web": "172.20.0.3"})
	if cfg := Build(defaults(), []*docker.Container{self, tooMany}, self, fakeFS{}); len(cfg.VHosts) != 0 {
		t.Fatalf("container with >%d VIRTUAL_HOST entries must be rejected", maxHostsPerContainer)
	}

	// Overlong host (>253 chars) ignored.
	longHost := ctr("long", map[string]string{"VIRTUAL_HOST": strings.Repeat("a", 250) + ".test"}, nil, map[string]string{"web": "172.20.0.3"})
	if cfg := Build(defaults(), []*docker.Container{self, longHost}, self, fakeFS{}); len(cfg.VHosts) != 0 {
		t.Fatal("overlong VIRTUAL_HOST must be rejected")
	}

	// Named nginx location (@foo) rejected.
	namedLoc := ctr("named", map[string]string{"VIRTUAL_HOST": "app.test", "VIRTUAL_PATH": "@internal"}, nil, map[string]string{"web": "172.20.0.3"})
	if cfg := Build(defaults(), []*docker.Container{self, namedLoc}, self, fakeFS{}); len(cfg.VHosts) != 0 {
		t.Fatal("named location VIRTUAL_PATH must be rejected")
	}

	// Invalid LETSENCRYPT_EMAIL rejected.
	badEmail := ctr("email", map[string]string{"VIRTUAL_HOST": "app.test", "LETSENCRYPT_EMAIL": "not an email"}, nil, map[string]string{"web": "172.20.0.3"})
	if cfg := Build(defaults(), []*docker.Container{self, badEmail}, self, fakeFS{}); len(cfg.VHosts) != 0 {
		t.Fatal("invalid LETSENCRYPT_EMAIL must be rejected")
	}

	// UDP-only or non-numeric ExposedPorts must not be used as TCP upstream port.
	udp := ctr("udp", map[string]string{"VIRTUAL_HOST": "udp.test"}, nil, map[string]string{"web": "172.20.0.3"}, "53/udp")
	badPort := ctr("badp", map[string]string{"VIRTUAL_HOST": "badp.test"}, nil, map[string]string{"web": "172.20.0.4"}, "99999/tcp")
	cfg := Build(defaults(), []*docker.Container{self, udp, badPort}, self, fakeFS{})
	for _, up := range cfg.Upstreams {
		if len(up.Servers) != 1 || !strings.HasSuffix(up.Servers[0], ":80") {
			t.Errorf("expected fallback to port 80, got %v", up.Servers)
		}
	}
}

func TestIsolateAbortsOnContextTimeout(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	containers := []*docker.Container{self}
	for _, h := range []string{"a.test", "b.test", "c.test"} {
		containers = append(containers, ctr(h, map[string]string{"VIRTUAL_HOST": h}, nil, map[string]string{"web": "172.20.0.3"}))
	}
	cfg := Build(defaults(), containers, self, fakeFS{})
	calls := 0
	bad := Isolate(cfg, func(c *Config) error {
		calls++
		if len(c.VHosts) == 0 {
			return nil
		}
		return context.DeadlineExceeded
	})
	if bad != nil {
		t.Fatalf("Isolate must abort and return nil on timeout, got %v", bad)
	}
	if calls > 2 {
		t.Fatalf("Isolate should stop immediately after timeout, made %d calls", calls)
	}
}

func TestMTLSClientCertificates(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{
		CertDir + "/app.test.crt":     true,
		CertDir + "/app.test.key":     true,
		CertDir + "/app.test.ca.crt":  true,
		CertDir + "/app.test.crl.pem": true,
		CertDir + "/nocli.test.crt":   true,
		CertDir + "/nocli.test.key":   true,
	}

	// Host with <host>.ca.crt + <host>.crl.pem automatically enables ssl_verify_client on.
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "SSL_VERIFY_DEPTH": "2"}, nil, map[string]string{"web": "172.20.0.3"})
	cfg := Build(defaults(), []*docker.Container{self, c}, self, fs)
	out := render(t, cfg)
	for _, want := range []string{
		"ssl_client_certificate /etc/nginx/certs/app.test.ca.crt;",
		"ssl_crl /etc/nginx/certs/app.test.crl.pem;",
		"ssl_verify_client on;",
		"ssl_verify_depth 2;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered config is missing %q", want)
		}
	}
	files := cfg.Files()
	for _, f := range []string{CertDir + "/app.test.ca.crt", CertDir + "/app.test.crl.pem"} {
		if !slices.Contains(files, f) {
			t.Errorf("Config.Files() must track %s", f)
		}
	}

	// Container cannot weaken proxy-level SSL_VERIFY_CLIENT=on.
	s, err := SettingsFromEnv(map[string]string{"SSL_VERIFY_CLIENT": "on"})
	if err != nil {
		t.Fatal(err)
	}
	weaker := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test", "SSL_VERIFY_CLIENT": "off"}, nil, map[string]string{"web": "172.20.0.3"})
	cfg = Build(s, []*docker.Container{self, weaker}, self, fs)
	if got := cfg.VHosts[0].VerifyClient; got != "on" {
		t.Fatalf("container weakened proxy SSL_VERIFY_CLIENT=on to %q", got)
	}

	// SSL_VERIFY_CLIENT=on without a CA file fails closed (ssl_reject_handshake on).
	noCA := ctr("nocli", map[string]string{"VIRTUAL_HOST": "nocli.test", "SSL_VERIFY_CLIENT": "on"}, nil, map[string]string{"web": "172.20.0.4"})
	cfg = Build(defaults(), []*docker.Container{self, noCA}, self, fs)
	if cfg.VHosts[0].Cert != "" {
		t.Fatalf("SSL_VERIFY_CLIENT=on without CA must fail closed, got Cert=%q", cfg.VHosts[0].Cert)
	}
	if !strings.Contains(render(t, cfg), "ssl_reject_handshake on;") {
		t.Fatal("host missing client CA must reject HTTPS handshakes")
	}

	// Invalid values are refused.
	if _, err := SettingsFromEnv(map[string]string{"SSL_VERIFY_CLIENT": "bogus"}); err == nil {
		t.Error("invalid proxy SSL_VERIFY_CLIENT must fail")
	}
	if _, err := SettingsFromEnv(map[string]string{"SSL_VERIFY_DEPTH": "99"}); err == nil {
		t.Error("out-of-range proxy SSL_VERIFY_DEPTH must fail")
	}
	badCtr := ctr("bad", map[string]string{"VIRTUAL_HOST": "app.test", "SSL_VERIFY_CLIENT": "bogus"}, nil, map[string]string{"web": "172.20.0.5"})
	if cfg := Build(defaults(), []*docker.Container{self, badCtr}, self, fs); len(cfg.VHosts) != 0 {
		t.Error("container with invalid SSL_VERIFY_CLIENT must be rejected")
	}
}

func TestProxyProtocolSettingsAndRender(t *testing.T) {
	// ENABLE_PROXY_PROTOCOL=true without TRUSTED_PROXIES must be refused.
	if _, err := SettingsFromEnv(map[string]string{"ENABLE_PROXY_PROTOCOL": "true"}); err == nil {
		t.Fatal("ENABLE_PROXY_PROTOCOL=true without TRUSTED_PROXIES must fail")
	}

	s, err := SettingsFromEnv(map[string]string{
		"ENABLE_PROXY_PROTOCOL": "true",
		"TRUSTED_PROXIES":       "10.0.0.5",
	})
	if err != nil {
		t.Fatal(err)
	}
	if s.RealIPHeader != "proxy_protocol" {
		t.Fatalf("RealIPHeader = %q, want proxy_protocol", s.RealIPHeader)
	}
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, nil, map[string]string{"web": "172.20.0.3"})
	out := render(t, Build(s, []*docker.Container{self, c}, self, fakeFS{}))
	for _, want := range []string{
		"set_real_ip_from 10.0.0.5/32;",
		"real_ip_header proxy_protocol;",
		"listen 80 proxy_protocol default_server;",
		"listen 443 ssl proxy_protocol default_server;",
		"listen 80 proxy_protocol;",
		"listen 443 ssl proxy_protocol;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("PROXY protocol config missing %q", want)
		}
	}
}

func TestHTTP3DefaultsOffAndRendersCleanly(t *testing.T) {
	self := ctr("proxy", nil, nil, map[string]string{"web": "172.20.0.2"})
	fs := fakeFS{CertDir + "/app.test.crt": true, CertDir + "/app.test.key": true}

	// Off by default, and container label cannot enable it.
	c := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, map[string]string{labelPrefix + "http3.enable": "true"}, map[string]string{"web": "172.20.0.3"})
	out := render(t, Build(defaults(), []*docker.Container{self, c}, self, fs))
	if strings.Contains(out, "quic") || strings.Contains(out, "Alt-Svc") {
		t.Fatal("HTTP/3 must remain disabled when ENABLE_HTTP3 is false")
	}

	// Enabled on proxy: fallback default_server gets reuseport once, vhost gets quic + Alt-Svc.
	s, err := SettingsFromEnv(map[string]string{"ENABLE_HTTP3": "true"})
	if err != nil {
		t.Fatal(err)
	}
	out = render(t, Build(s, []*docker.Container{self, c}, self, fs))
	if strings.Count(out, "reuseport") != 1 {
		t.Fatalf("expected exactly one reuseport directive, got %d:\n%s", strings.Count(out, "reuseport"), out)
	}
	for _, want := range []string{
		"listen 443 quic reuseport;",
		"listen 443 quic;",
		`add_header Alt-Svc 'h3=":443"; ma=86400' always;`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("HTTP/3 config missing %q", want)
		}
	}

	// Container label http3.enable=false disables Alt-Svc and non-default quic.
	off := ctr("app", map[string]string{"VIRTUAL_HOST": "app.test"}, map[string]string{labelPrefix + "http3.enable": "false"}, map[string]string{"web": "172.20.0.3"})
	out = render(t, Build(s, []*docker.Container{self, off}, self, fs))
	if strings.Contains(out, "Alt-Svc") {
		t.Fatal("http3.enable=false must suppress Alt-Svc header")
	}
}
