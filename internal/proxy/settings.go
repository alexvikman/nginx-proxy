// Package proxy turns running containers into an nginx configuration.
package proxy

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Label prefix shared with upstream nginx-proxy, kept for drop-in compatibility.
const labelPrefix = "com.github.nginx-proxy.nginx-proxy."

// LabelPrefix is the prefix of every container label Build reads.
const LabelPrefix = labelPrefix

// ContainerEnv lists every environment variable of a proxied container that
// Build reads. The socket proxy passes on only these, so other variables,
// such as passwords, never reach nginx-proxy. A test keeps the list complete.
var ContainerEnv = []string{
	"ACME_HTTP_CHALLENGE_LOCATION",
	"CERT_NAME",
	"ENABLE_HTTP_ON_MISSING_CERT",
	"EXTERNAL_HTTPS_PORT",
	"EXTERNAL_HTTP_PORT",
	"HSTS",
	"HTTPS_METHOD",
	"LETSENCRYPT_EMAIL",
	"LETSENCRYPT_HOST",
	"LETSENCRYPT_TEST",
	"NETWORK_ACCESS",
	"SERVER_TOKENS",
	"SSL_POLICY",
	"SSL_VERIFY_CLIENT",
	"SSL_VERIFY_DEPTH",
	"VIRTUAL_DEST",
	"VIRTUAL_HOST",
	"VIRTUAL_HOST_MULTIPORTS",
	"VIRTUAL_PATH",
	"VIRTUAL_PORT",
	"VIRTUAL_PROTO",
	"VIRTUAL_ROOT",
}

// Settings are the proxy-wide options, read from the proxy container's environment.
type Settings struct {
	Version string

	DefaultHost             string
	DefaultRoot             string
	HTTPSMethod             string
	HSTS                    string
	SSLPolicy               string
	MinSSLPolicy            string
	SSLVerifyClient         string
	SSLVerifyDepth          string
	HTTPPort                string
	HTTPSPort               string
	NonGetRedirect          string
	Resolvers               string
	LogFormat               string
	LogFormatEscape         string
	ACMEChallenge           bool
	ACMEAcceptUnknownHost   bool
	EnableHTTP2             bool
	EnableHTTP3             bool
	EnableProxyProtocol     bool
	EnableIPv6              bool
	EnableHTTPOnMissingCert bool
	EnableAccessLog         bool
	LogJSON                 bool
	TrustDefaultCert        bool
	TrustDownstreamProxy    bool
	PreferIPv6Network       bool
	UpstreamSSLVerify       bool
	UpstreamSSLCA           string

	// TrustedProxies are the proxies in front (TRUSTED_PROXIES). When set,
	// they replace TrustDownstreamProxy: the client address is taken from
	// RealIPHeader, and X-Forwarded-* headers are believed, only for
	// requests that come from them.
	TrustedProxies   TrustedProxies
	RealIPHeader     string
	SHA1UpstreamName bool

	// Built-in ACME client.
	ACMEEnabled  bool
	ACMECAURI    string
	DefaultEmail string
}

// LetsEncrypt production and staging directories.
const (
	LetsEncryptProduction = "https://acme-v02.api.letsencrypt.org/directory"
	LetsEncryptStaging    = "https://acme-staging-v02.api.letsencrypt.org/directory"
)

// SettingsFromEnv reads Settings from an environment map, using the same
// variable names and defaults as upstream nginx-proxy. It fails only for
// settings that would otherwise leave the proxy less secure than asked for.
func SettingsFromEnv(env map[string]string) (Settings, error) {
	str := func(k, def string) string {
		if v := strings.TrimSpace(env[k]); v != "" {
			return v
		}
		return def
	}
	trusted, err := ParseTrustedProxies(env["TRUSTED_PROXIES"])
	if err != nil {
		return Settings{}, err
	}
	enableProxyProtocol := parseBool(env, "ENABLE_PROXY_PROTOCOL", false)
	if enableProxyProtocol && trusted.Empty() {
		return Settings{}, fmt.Errorf("ENABLE_PROXY_PROTOCOL=true requires TRUSTED_PROXIES to be set so only your load balancer can supply client addresses")
	}
	var realIPHeader string
	rawRealIP := strings.TrimSpace(env["REAL_IP_HEADER"])
	if enableProxyProtocol && (rawRealIP == "" || rawRealIP == "proxy_protocol") {
		realIPHeader = "proxy_protocol"
	} else {
		realIPHeader, err = ParseRealIPHeader(rawRealIP, trusted)
		if err != nil {
			return Settings{}, err
		}
	}
	if !trusted.Empty() && parseBool(env, "TRUST_DOWNSTREAM_PROXY", false) {
		warn("TRUST_DOWNSTREAM_PROXY=true is ignored: TRUSTED_PROXIES decides which forwarded headers are believed")
	}
	sslVerifyClient := str("SSL_VERIFY_CLIENT", "")
	if !slices.Contains(verifyClientModes, sslVerifyClient) {
		return Settings{}, fmt.Errorf("SSL_VERIFY_CLIENT: unsupported value %q (use on, off, optional or optional_no_ca)", sslVerifyClient)
	}
	sslVerifyDepth := ""
	if v := str("SSL_VERIFY_DEPTH", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 10 {
			return Settings{}, fmt.Errorf("SSL_VERIFY_DEPTH must be an integer between 1 and 10, got %q", v)
		}
		sslVerifyDepth = strconv.Itoa(n)
	}
	sslPolicy := str("SSL_POLICY", "Mozilla-Intermediate")
	if !slices.Contains(sslPolicies[1:], sslPolicy) {
		warn("unsupported SSL_POLICY, using Mozilla-Intermediate", "value", sslPolicy)
		sslPolicy = "Mozilla-Intermediate"
	}
	minSSLPolicy := str("MIN_SSL_POLICY", "")
	if minSSLPolicy == "" {
		if sslPolicy == "Mozilla-Old" {
			minSSLPolicy = "Mozilla-Old"
		} else {
			minSSLPolicy = "Mozilla-Intermediate"
		}
	} else if !slices.Contains(sslPolicies[1:], minSSLPolicy) {
		return Settings{}, fmt.Errorf("MIN_SSL_POLICY: unsupported policy %q (use Mozilla-Old, Mozilla-Intermediate or Mozilla-Modern)", minSSLPolicy)
	}
	if sslPolicyRank(sslPolicy) < sslPolicyRank(minSSLPolicy) {
		sslPolicy = minSSLPolicy
	}
	upstreamSSLVerify := parseBool(env, "UPSTREAM_SSL_VERIFY", false)
	upstreamSSLCA := str("UPSTREAM_SSL_CA", "/etc/ssl/certs/ca-certificates.crt")
	if upstreamSSLVerify && (!safeToken(upstreamSSLCA) || !strings.HasPrefix(upstreamSSLCA, "/") || strings.Contains(upstreamSSLCA, "$")) {
		return Settings{}, fmt.Errorf("UPSTREAM_SSL_CA: %q is not a valid absolute path", upstreamSSLCA)
	}
	return Settings{
		Version:                 str("NGINX_PROXY_VERSION", "dev"),
		DefaultHost:             str("DEFAULT_HOST", ""),
		DefaultRoot:             str("DEFAULT_ROOT", "404"),
		HTTPSMethod:             httpsMethod(str("HTTPS_METHOD", "redirect")),
		HSTS:                    strings.ReplaceAll(str("HSTS", "max-age=31536000"), `"`, ""),
		SSLPolicy:               sslPolicy,
		MinSSLPolicy:            minSSLPolicy,
		SSLVerifyClient:         sslVerifyClient,
		SSLVerifyDepth:          sslVerifyDepth,
		HTTPPort:                str("HTTP_PORT", "80"),
		HTTPSPort:               str("HTTPS_PORT", "443"),
		NonGetRedirect:          str("NON_GET_REDIRECT", "301"),
		Resolvers:               str("RESOLVERS", ""),
		LogFormat:               str("LOG_FORMAT", ""),
		LogFormatEscape:         str("LOG_FORMAT_ESCAPE", "default"),
		ACMEChallenge:           str("ACME_HTTP_CHALLENGE_LOCATION", "true") != "false",
		ACMEAcceptUnknownHost:   parseBool(env, "ACME_HTTP_CHALLENGE_ACCEPT_UNKNOWN_HOST", false),
		EnableHTTP2:             parseBool(env, "ENABLE_HTTP2", true),
		EnableHTTP3:             parseBool(env, "ENABLE_HTTP3", false),
		EnableProxyProtocol:     enableProxyProtocol,
		EnableIPv6:              parseBool(env, "ENABLE_IPV6", false),
		EnableHTTPOnMissingCert: parseBool(env, "ENABLE_HTTP_ON_MISSING_CERT", true),
		EnableAccessLog:         !parseBool(env, "DISABLE_ACCESS_LOGS", false),
		LogJSON:                 parseBool(env, "LOG_JSON", false),
		TrustDefaultCert:        parseBool(env, "TRUST_DEFAULT_CERT", true),
		TrustDownstreamProxy:    parseBool(env, "TRUST_DOWNSTREAM_PROXY", false),
		PreferIPv6Network:       parseBool(env, "PREFER_IPV6_NETWORK", false),
		UpstreamSSLVerify:       upstreamSSLVerify,
		UpstreamSSLCA:           upstreamSSLCA,
		SHA1UpstreamName:        parseBool(env, "SHA1_UPSTREAM_NAME", false),
		ACMEEnabled:             parseBool(env, "ENABLE_ACME", true),
		ACMECAURI:               str("ACME_CA_URI", LetsEncryptProduction),
		DefaultEmail:            str("DEFAULT_EMAIL", ""),
		TrustedProxies:          trusted,
		RealIPHeader:            realIPHeader,
	}, nil
}

func parseBool(env map[string]string, key string, def bool) bool {
	v := strings.TrimSpace(env[key])
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		warn("ignoring invalid boolean", "var", key, "value", v)
		return def
	}
	return b
}

func httpsMethod(v string) string {
	switch v {
	case "redirect", "noredirect", "nohttp", "nohttps":
		return v
	}
	warn("unknown HTTPS_METHOD, using redirect", "value", v)
	return "redirect"
}
