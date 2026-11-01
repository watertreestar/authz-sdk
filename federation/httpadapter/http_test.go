package httpadapter

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestDecodeSAMLResponse(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("<Response>host-verifies-this</Response>"))
	request := httptest.NewRequest(http.MethodPost, "/saml/acs", strings.NewReader(url.Values{"SAMLResponse": {encoded}, "RelayState": {"opaque-state"}}.Encode()))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := (Decoder{}).DecodeResponse(request)
	if err != nil || response.RelayState != "opaque-state" || !strings.Contains(string(response.AssertionXML), "host-verifies") {
		t.Fatalf("response=%#v err=%v", response, err)
	}
}

func TestSAMLDecoderRejectsUnsafeInput(t *testing.T) {
	for _, body := range []string{
		"SAMLResponse=bad-base64",
		"SAMLResponse=YQ%3D%3D&SAMLResponse=Yg%3D%3D",
		"SAMLResponse=YQ%3D%3D&unknown=x",
	} {
		request := httptest.NewRequest(http.MethodPost, "/saml/acs", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if _, err := (Decoder{}).DecodeResponse(request); err == nil {
			t.Fatalf("accepted %q", body)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/saml/acs", strings.NewReader("SAMLResponse="+base64.StdEncoding.EncodeToString([]byte("too large"))))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := (Decoder{MaxAssertionBytes: 2}).DecodeResponse(request); err == nil {
		t.Fatal("accepted oversized assertion")
	}
}

func TestDecodeRedirectRequest(t *testing.T) {
	query := url.Values{"SAMLRequest": {base64.StdEncoding.EncodeToString([]byte("compressed"))}, "RelayState": {"state"}, "SigAlg": {"rsa-sha256"}, "Signature": {"signature"}}
	request := httptest.NewRequest(http.MethodGet, "/saml/login?"+query.Encode(), nil)
	decoded, err := (Decoder{}).DecodeRedirectRequest(request)
	if err != nil || string(decoded.SAMLRequest) != "compressed" || decoded.Signature != "signature" {
		t.Fatalf("decoded=%#v err=%v", decoded, err)
	}
}
