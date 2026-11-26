package httpauth

import (
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

var ErrRequestMetadataInvalid = sdkerr.New(sdkerr.CodeRequestMetadataInvalid, sdkerr.ClassInvalidArgument, "invalid request metadata")

type RequestMetadata struct {
	Scheme         string
	Host           string
	ExternalOrigin string
	ClientIP       netip.Addr
	RequestID      string
}

type RequestMetadataResolver interface {
	ResolveRequestMetadata(*http.Request) (RequestMetadata, error)
}

type RequestMetadataResolverFunc func(*http.Request) (RequestMetadata, error)

func (f RequestMetadataResolverFunc) ResolveRequestMetadata(r *http.Request) (RequestMetadata, error) {
	return f(r)
}

type TrustedProxy interface {
	IsTrustedProxy(netip.Addr) bool
}

type TrustedProxyFunc func(netip.Addr) bool

func (f TrustedProxyFunc) IsTrustedProxy(address netip.Addr) bool { return f(address) }

type PrefixTrustedProxies []netip.Prefix

func (p PrefixTrustedProxies) IsTrustedProxy(address netip.Addr) bool {
	for _, prefix := range p {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// DirectRequestMetadataResolver ignores all forwarding headers.
type DirectRequestMetadataResolver struct{ RequestIDHeader string }

func (r DirectRequestMetadataResolver) ResolveRequestMetadata(request *http.Request) (RequestMetadata, error) {
	if request == nil {
		return RequestMetadata{}, ErrRequestMetadataInvalid
	}
	peer, err := remoteIP(request.RemoteAddr)
	if err != nil || !validHost(request.Host) {
		return RequestMetadata{}, ErrRequestMetadataInvalid
	}
	scheme := "http"
	if request.TLS != nil {
		scheme = "https"
	}
	headerName := defaultHeader(r.RequestIDHeader, "X-Request-ID")
	if !validHeaderName(headerName) {
		return RequestMetadata{}, ErrRequestMetadataInvalid
	}
	requestID, err := uniqueMetadataHeader(request, headerName, false)
	if err != nil {
		return RequestMetadata{}, err
	}
	return RequestMetadata{Scheme: scheme, Host: request.Host, ExternalOrigin: scheme + "://" + request.Host, ClientIP: peer, RequestID: requestID}, nil
}

// ForwardedRequestMetadataResolver consumes X-Forwarded-* only when the
// immediate peer is explicitly trusted. It never changes trust based on a
// request header. RFC Forwarded is deliberately not mixed with X-Forwarded-*.
type ForwardedRequestMetadataResolver struct {
	TrustedProxies  TrustedProxy
	RequestIDHeader string
}

func (r ForwardedRequestMetadataResolver) ResolveRequestMetadata(request *http.Request) (RequestMetadata, error) {
	direct, err := (DirectRequestMetadataResolver{RequestIDHeader: r.RequestIDHeader}).ResolveRequestMetadata(request)
	if err != nil {
		return RequestMetadata{}, err
	}
	if r.TrustedProxies == nil || !r.TrustedProxies.IsTrustedProxy(direct.ClientIP) {
		return direct, nil
	}
	if len(request.Header.Values("Forwarded")) != 0 {
		return RequestMetadata{}, ErrRequestMetadataInvalid
	}
	proto, err := uniqueMetadataHeader(request, "X-Forwarded-Proto", true)
	if err != nil {
		return RequestMetadata{}, err
	}
	if proto != "" {
		proto = strings.ToLower(proto)
		if proto != "http" && proto != "https" {
			return RequestMetadata{}, ErrRequestMetadataInvalid
		}
		direct.Scheme = proto
	}
	host, err := uniqueMetadataHeader(request, "X-Forwarded-Host", true)
	if err != nil {
		return RequestMetadata{}, err
	}
	if host != "" {
		if !validHost(host) {
			return RequestMetadata{}, ErrRequestMetadataInvalid
		}
		direct.Host = host
	}
	values := request.Header.Values("X-Forwarded-For")
	if len(values) > 1 {
		return RequestMetadata{}, ErrRequestMetadataInvalid
	}
	if len(values) == 1 {
		parts := strings.Split(values[0], ",")
		chain := make([]netip.Addr, len(parts))
		for i, part := range parts {
			address, parseErr := netip.ParseAddr(strings.TrimSpace(part))
			if parseErr != nil {
				return RequestMetadata{}, ErrRequestMetadataInvalid
			}
			chain[i] = address.Unmap()
		}
		client := direct.ClientIP
		for i := len(chain) - 1; i >= 0 && r.TrustedProxies.IsTrustedProxy(client); i-- {
			client = chain[i]
		}
		direct.ClientIP = client
	}
	direct.ExternalOrigin = direct.Scheme + "://" + direct.Host
	return direct, nil
}

func (r ForwardedRequestMetadataResolver) ResolveExternalOrigin(request *http.Request) (string, error) {
	metadata, err := r.ResolveRequestMetadata(request)
	return metadata.ExternalOrigin, err
}

func remoteIP(value string) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(value)
	if err != nil {
		host = value
	}
	address, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return netip.Addr{}, err
	}
	return address.Unmap(), nil
}

func validHost(value string) bool {
	if value == "" || strings.ContainsAny(value, "\x00\r\n, /\\") {
		return false
	}
	parsed, err := url.Parse("//" + value)
	return err == nil && parsed.User == nil && parsed.Host == value && parsed.Hostname() != ""
}

func uniqueMetadataHeader(request *http.Request, name string, rejectComma bool) (string, error) {
	values := request.Header.Values(name)
	if len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 {
		return "", ErrRequestMetadataInvalid
	}
	value := strings.TrimSpace(values[0])
	if value == "" || len(value) > 1024 || strings.ContainsAny(value, "\x00\r\n") || rejectComma && strings.Contains(value, ",") {
		return "", ErrRequestMetadataInvalid
	}
	return value, nil
}

func defaultHeader(value, fallback string) string {
	if value = strings.TrimSpace(value); value != "" {
		return value
	}
	return fallback
}

func validHeaderName(value string) bool {
	if value == "" {
		return false
	}
	for _, character := range value {
		if character > 127 || !(character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", character)) {
			return false
		}
	}
	return true
}
