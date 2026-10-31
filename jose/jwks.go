package jose

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
)

// JWK contains public signing material only. Private/symmetric fields are never
// exported and are rejected by ParseJWKS. Supported profiles match JWT support.
type JWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	Curve     string `json:"crv,omitempty"`
	X         string `json:"x,omitempty"`
	N         string `json:"n,omitempty"`
	E         string `json:"e,omitempty"`
}
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// MarshalJSON keeps the required keys member an array even for a zero value.
func (s JWKS) MarshalJSON() ([]byte, error) {
	keys := s.Keys
	if keys == nil {
		keys = []JWK{}
	}
	return json.Marshal(struct {
		Keys []JWK `json:"keys"`
	}{keys})
}

func PublicJWK(id string, public crypto.PublicKey) (JWK, error) {
	k := JWK{KeyID: id, Use: "sig"}
	if id == "" {
		return JWK{}, ErrKeyUnavailable
	}
	switch p := public.(type) {
	case ed25519.PublicKey:
		if len(p) != ed25519.PublicKeySize {
			return JWK{}, ErrKeyUnavailable
		}
		k.KeyType, k.Algorithm, k.Curve, k.X = "OKP", "EdDSA", "Ed25519", base64.RawURLEncoding.EncodeToString(p)
	case *rsa.PublicKey:
		if p == nil || p.N == nil || p.N.BitLen() < 2048 || p.E < 3 || p.E%2 == 0 {
			return JWK{}, ErrKeyUnavailable
		}
		k.KeyType, k.Algorithm = "RSA", "RS256"
		k.N = base64.RawURLEncoding.EncodeToString(p.N.Bytes())
		k.E = base64.RawURLEncoding.EncodeToString(big.NewInt(int64(p.E)).Bytes())
	default:
		return JWK{}, ErrKeyUnavailable
	}
	return k, nil
}
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	if k.KeyID == "" || k.Use != "sig" {
		return nil, ErrKeyUnavailable
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	if k.KeyType == "OKP" && k.Algorithm == "EdDSA" && k.Curve == "Ed25519" && k.N == "" && k.E == "" {
		x, err := decode(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, ErrKeyUnavailable
		}
		return ed25519.PublicKey(x), nil
	}
	if k.KeyType == "RSA" && k.Algorithm == "RS256" && k.Curve == "" && k.X == "" {
		n, err := decode(k.N)
		if err != nil || len(n) == 0 || n[0] == 0 {
			return nil, ErrKeyUnavailable
		}
		e, err := decode(k.E)
		if err != nil || len(e) == 0 || len(e) > 4 || e[0] == 0 {
			return nil, ErrKeyUnavailable
		}
		exponent := new(big.Int).SetBytes(e).Int64()
		if exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
			return nil, ErrKeyUnavailable
		}
		p := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(exponent)}
		if p.N.BitLen() < 2048 {
			return nil, ErrKeyUnavailable
		}
		return p, nil
	}
	return nil, ErrKeyUnavailable
}

// ParseJWKS is a strict SDK profile, not a general-purpose JWK parser. The host
// authenticates the source and manages caching, refresh and key lifecycle.
func ParseJWKS(data []byte) (JWKS, error) {
	var set JWKS
	if len(data) > 1024*1024 || !bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || strictJSON(data, &set) != nil || set.Keys == nil || len(set.Keys) > 128 {
		return JWKS{}, ErrMalformedToken
	}
	seen := map[string]bool{}
	for _, k := range set.Keys {
		if seen[k.KeyID] {
			return JWKS{}, ErrKeyUnavailable
		}
		seen[k.KeyID] = true
		if _, err := k.PublicKey(); err != nil {
			return JWKS{}, err
		}
	}
	return set, nil
}
