package httpauth

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestDirectMetadataIgnoresForwardingHeaders(t *testing.T) {
	request := httptest.NewRequest("GET", "http://internal.local/path", nil)
	request.RemoteAddr = "192.0.2.10:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.9")
	request.Header.Set("X-Forwarded-Proto", "https")
	metadata, err := (DirectRequestMetadataResolver{}).ResolveRequestMetadata(request)
	if err != nil || metadata.ClientIP.String() != "192.0.2.10" || metadata.ExternalOrigin != "http://internal.local" {
		t.Fatalf("metadata=%#v err=%v", metadata, err)
	}
}

func TestForwardedMetadataRequiresTrustedImmediatePeer(t *testing.T) {
	trusted := PrefixTrustedProxies{netip.MustParsePrefix("10.0.0.0/8")}
	resolver := ForwardedRequestMetadataResolver{TrustedProxies: trusted}
	request := httptest.NewRequest("GET", "http://internal.local/path", nil)
	request.RemoteAddr = "10.0.0.2:1234"
	request.Header.Set("X-Forwarded-For", "203.0.113.9, 10.0.0.1")
	request.Header.Set("X-Forwarded-Proto", "https")
	request.Header.Set("X-Forwarded-Host", "iam.example.com")
	metadata, err := resolver.ResolveRequestMetadata(request)
	if err != nil || metadata.ClientIP.String() != "203.0.113.9" || metadata.ExternalOrigin != "https://iam.example.com" {
		t.Fatalf("metadata=%#v err=%v", metadata, err)
	}
	request.RemoteAddr = "192.0.2.2:1234"
	metadata, err = resolver.ResolveRequestMetadata(request)
	if err != nil || metadata.ClientIP.String() != "192.0.2.2" || metadata.ExternalOrigin != "http://internal.local" {
		t.Fatalf("untrusted metadata=%#v err=%v", metadata, err)
	}
}

func TestForwardedMetadataRejectsAmbiguity(t *testing.T) {
	resolver := ForwardedRequestMetadataResolver{TrustedProxies: TrustedProxyFunc(func(netip.Addr) bool { return true })}
	request := httptest.NewRequest("GET", "http://internal.local", nil)
	request.RemoteAddr = "10.0.0.1:1"
	request.Header.Add("X-Forwarded-Proto", "https")
	request.Header.Add("X-Forwarded-Proto", "http")
	if _, err := resolver.ResolveRequestMetadata(request); err == nil {
		t.Fatal("ambiguous forwarded proto accepted")
	}
}
