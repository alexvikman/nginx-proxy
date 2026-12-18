package docker

import (
	"net/http"
	"testing"
)

func TestNewHTTPIgnoresEnvProxyAndRejectsEmptyHost(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9999")
	hc, base, err := NewHTTP("tcp://socket-proxy:2375")
	if err != nil {
		t.Fatal(err)
	}
	if base != "http://socket-proxy:2375" {
		t.Fatalf("base = %q", base)
	}
	tr, ok := hc.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatalf("TCP Docker client must disable HTTP_PROXY (Transport=%T, ProxySet=%v)", hc.Transport, tr.Proxy != nil)
	}
	if _, _, err := NewHTTP("tcp://"); err == nil {
		t.Fatal("tcp:// without host must be rejected")
	}
}
