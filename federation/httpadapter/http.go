// Package httpadapter provides strict net/http extraction for SAML bindings.
// It does not parse XML, verify signatures, decompress Redirect payloads,
// register routes, or start a server; those remain host responsibilities.
package httpadapter

import (
	"encoding/base64"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	defaultMaxFormBytes      int64 = 1024 * 1024
	defaultMaxAssertionBytes       = 512 * 1024
)

var ErrInvalidHTTPRequest = sdkerr.New(sdkerr.CodeFederationInvalid, sdkerr.ClassInvalidArgument, "invalid saml http request")

type Decoder struct {
	MaxFormBytes      int64
	MaxAssertionBytes int
}

type Response struct {
	AssertionXML []byte
	RelayState   string
}

// RedirectRequest contains the still-compressed SAMLRequest and its signature
// inputs. The host must perform bounded DEFLATE, XML hardening, trust lookup,
// and signature validation using the original binding rules.
type RedirectRequest struct {
	SAMLRequest []byte
	RelayState  string
	SigAlg      string
	Signature   string
}

func (d Decoder) DecodeResponse(request *http.Request) (Response, error) {
	values, err := d.decodeForm(request)
	if err != nil {
		return Response{}, err
	}
	if err := strictValues(values, map[string]bool{"SAMLResponse": true, "RelayState": true}); err != nil {
		return Response{}, err
	}
	encoded := values.Get("SAMLResponse")
	if encoded == "" || len(values.Get("RelayState")) > 1024 {
		return Response{}, ErrInvalidHTTPRequest
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) == 0 || len(decoded) > d.maxAssertionBytes() {
		return Response{}, ErrInvalidHTTPRequest
	}
	return Response{AssertionXML: decoded, RelayState: values.Get("RelayState")}, nil
}

func (d Decoder) DecodeRedirectRequest(request *http.Request) (RedirectRequest, error) {
	if request == nil || request.URL == nil || request.Method != http.MethodGet {
		return RedirectRequest{}, ErrInvalidHTTPRequest
	}
	values, err := url.ParseQuery(request.URL.RawQuery)
	if err != nil {
		return RedirectRequest{}, ErrInvalidHTTPRequest
	}
	if err := strictValues(values, map[string]bool{"SAMLRequest": true, "RelayState": true, "SigAlg": true, "Signature": true}); err != nil {
		return RedirectRequest{}, err
	}
	if values.Get("SAMLRequest") == "" || values.Get("SigAlg") == "" || values.Get("Signature") == "" || len(values.Get("RelayState")) > 1024 {
		return RedirectRequest{}, ErrInvalidHTTPRequest
	}
	compressed, err := base64.StdEncoding.Strict().DecodeString(values.Get("SAMLRequest"))
	if err != nil || len(compressed) == 0 || len(compressed) > d.maxAssertionBytes() {
		return RedirectRequest{}, ErrInvalidHTTPRequest
	}
	return RedirectRequest{SAMLRequest: compressed, RelayState: values.Get("RelayState"), SigAlg: values.Get("SigAlg"), Signature: values.Get("Signature")}, nil
}

func (d Decoder) decodeForm(request *http.Request) (url.Values, error) {
	if request == nil || request.Method != http.MethodPost || request.Body == nil {
		return nil, ErrInvalidHTTPRequest
	}
	mediaType, _, err := mime.ParseMediaType(request.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/x-www-form-urlencoded" {
		return nil, ErrInvalidHTTPRequest
	}
	limit := d.MaxFormBytes
	if limit == 0 {
		limit = defaultMaxFormBytes
	}
	if limit < 1 {
		return nil, ErrInvalidHTTPRequest
	}
	body, err := io.ReadAll(io.LimitReader(request.Body, limit+1))
	if err != nil || int64(len(body)) > limit {
		return nil, ErrInvalidHTTPRequest
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return nil, ErrInvalidHTTPRequest
	}
	return values, nil
}

func (d Decoder) maxAssertionBytes() int {
	if d.MaxAssertionBytes == 0 {
		return defaultMaxAssertionBytes
	}
	return d.MaxAssertionBytes
}

func strictValues(values url.Values, allowed map[string]bool) error {
	for key, items := range values {
		if !allowed[key] || len(items) != 1 || strings.ContainsAny(key, "\x00\r\n") {
			return ErrInvalidHTTPRequest
		}
	}
	return nil
}
