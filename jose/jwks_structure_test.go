package jose

import (
	"encoding/json"
	"testing"
)

func TestJWKSRequiredArray(t *testing.T) {
	for _, raw := range []string{`null`, `{}`, `{"keys":null}`, `[]`, `{"keys":{},"keys":[]}`} {
		if _, err := ParseJWKS([]byte(raw)); err == nil {
			t.Fatalf("accepted %s", raw)
		}
	}
	data, err := json.Marshal(JWKS{})
	if err != nil || string(data) != `{"keys":[]}` {
		t.Fatal(string(data), err)
	}
	if _, err := ParseJWKS(data); err != nil {
		t.Fatal(err)
	}
}
func FuzzParseJWKS(f *testing.F) {
	for _, s := range []string{`null`, `{}`, `{"keys":[]}`, `{"keys":null}`, `{"keys":[{"kty":"RSA","kid":"k","use":"sig","alg":"RS256","n":"AA","e":"AQAB"}]}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		set, err := ParseJWKS(b)
		if err != nil {
			return
		}
		data, err := json.Marshal(set)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseJWKS(data); err != nil {
			t.Fatal(err)
		}
	})
}
