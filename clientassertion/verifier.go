// Package clientassertion verifies OAuth private_key_jwt assertions without
// storing private keys or replay state.
package clientassertion

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/keyring"
	"github.com/watertreestar/authz-sdk/replay"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const CredentialType = "private_key_jwt"

var (
	ErrInvalid           = sdkerr.New(sdkerr.CodeClientAssertionInvalid, sdkerr.ClassUnauthenticated, "invalid private_key_jwt assertion")
	ErrReplay            = sdkerr.New(sdkerr.CodeClientAssertionReplay, sdkerr.ClassUnauthenticated, "private_key_jwt assertion replayed")
	ErrReplayUnavailable = sdkerr.New(sdkerr.CodeReplayUnavailable, sdkerr.ClassUnavailable, "private_key_jwt replay protection unavailable")
)

type KeyResolver interface {
	ResolveClientKey(context.Context, string, string, keyring.Algorithm) (crypto.PublicKey, error)
}
type ClientResolver interface {
	ResolveClient(context.Context, string) (root.Client, error)
}

// ReplayValidator must atomically check and reserve (clientID, tokenID) until
// retainUntil, including clock skew. A live reservation must reject all retries.
// Implementations must fail closed on storage errors and be safe for concurrent use.
type ReplayValidator interface {
	ValidateAssertionID(context.Context, string, string, time.Time) error
}
type ReplayValidatorFunc func(context.Context, string, string, time.Time) error

func (f ReplayValidatorFunc) ValidateAssertionID(ctx context.Context, c, j string, e time.Time) error {
	return f(ctx, c, j, e)
}

type Config struct {
	Audience          string
	AllowedAlgorithms []keyring.Algorithm
	Keys              KeyResolver
	Clients           ClientResolver
	Replay            ReplayValidator
	ReplayProtector   replay.Protector
	MaxTTL            time.Duration
	ClockSkew         time.Duration
	MaxSize           int
	Clock             func() time.Time
}
type Verifier struct {
	config  Config
	allowed map[keyring.Algorithm]struct{}
}
type header struct {
	Algorithm string `json:"alg"`
	KeyID     string `json:"kid"`
	Type      string `json:"typ,omitempty"`
}
type audience []string

func (a *audience) UnmarshalJSON(data []byte) error {
	var one string
	if json.Unmarshal(data, &one) == nil {
		*a = []string{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(data, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type claims struct {
	Issuer    string   `json:"iss"`
	Subject   string   `json:"sub"`
	Audience  audience `json:"aud"`
	ExpiresAt int64    `json:"exp"`
	NotBefore int64    `json:"nbf,omitempty"`
	IssuedAt  int64    `json:"iat"`
	TokenID   string   `json:"jti"`
}

func NewVerifier(c Config) (*Verifier, error) {
	c.Audience = strings.TrimSpace(c.Audience)
	if c.Audience == "" || c.Keys == nil || c.Clients == nil || (c.Replay == nil && c.ReplayProtector == nil) || (c.Replay != nil && c.ReplayProtector != nil) || c.MaxTTL <= 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.MaxSize == 0 {
		c.MaxSize = 8192
	}
	if c.MaxSize < 256 || c.ClockSkew < 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	allowed := map[keyring.Algorithm]struct{}{}
	for _, a := range c.AllowedAlgorithms {
		if a != keyring.AlgorithmEdDSA && a != keyring.AlgorithmRS256 {
			return nil, sdkerr.ErrInvalidConfiguration
		}
		allowed[a] = struct{}{}
	}
	if len(allowed) == 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &Verifier{config: c, allowed: allowed}, nil
}
func (v *Verifier) VerifyClientCredential(ctx context.Context, input root.ClientCredential) (root.Client, error) {
	if input.Type != CredentialType || strings.TrimSpace(input.ClientID) == "" || len(input.Value) > v.config.MaxSize {
		return root.Client{}, ErrInvalid
	}
	h, c, signing, sig, err := parse(input.Value)
	if err != nil {
		return root.Client{}, ErrInvalid
	}
	alg := keyring.Algorithm(h.Algorithm)
	if _, ok := v.allowed[alg]; !ok || strings.TrimSpace(h.KeyID) == "" {
		return root.Client{}, ErrInvalid
	}
	if h.Type != "" && h.Type != "JWT" {
		return root.Client{}, ErrInvalid
	}
	if c.Issuer != input.ClientID || c.Subject != input.ClientID || c.TokenID == "" || !contains(c.Audience, v.config.Audience) {
		return root.Client{}, ErrInvalid
	}
	now := v.config.Clock().UTC()
	iat, nbf, exp := time.Unix(c.IssuedAt, 0), time.Unix(c.NotBefore, 0), time.Unix(c.ExpiresAt, 0)
	if c.IssuedAt <= 0 || c.ExpiresAt <= 0 || !exp.After(iat) || (c.NotBefore > 0 && (nbf.Before(iat) || !nbf.Before(exp))) || exp.Sub(iat) > v.config.MaxTTL || iat.After(now.Add(v.config.ClockSkew)) || !now.Before(exp.Add(v.config.ClockSkew)) || (c.NotBefore > 0 && now.Add(v.config.ClockSkew).Before(nbf)) {
		return root.Client{}, ErrInvalid
	}
	key, err := v.config.Keys.ResolveClientKey(ctx, input.ClientID, h.KeyID, alg)
	if err != nil || verify(key, alg, signing, sig) != nil {
		return root.Client{}, ErrInvalid
	}
	retainUntil := exp.Add(v.config.ClockSkew)
	if v.config.ReplayProtector != nil {
		key, keyErr := replay.Key(input.ClientID, c.TokenID)
		if keyErr != nil {
			return root.Client{}, ErrInvalid
		}
		reserved, reserveErr := v.config.ReplayProtector.Reserve(ctx, replay.NamespacePrivateKeyJWT, key, retainUntil)
		if reserveErr != nil {
			return root.Client{}, fmt.Errorf("%w: %v", ErrReplayUnavailable, reserveErr)
		}
		if !reserved {
			return root.Client{}, ErrReplay
		}
	} else if err := v.config.Replay.ValidateAssertionID(ctx, input.ClientID, c.TokenID, retainUntil); err != nil {
		return root.Client{}, fmt.Errorf("%w: %v", ErrReplay, err)
	}
	client, err := v.config.Clients.ResolveClient(ctx, input.ClientID)
	if err != nil || !client.Enabled || client.ID != input.ClientID {
		return root.Client{}, ErrInvalid
	}
	return client, nil
}
func parse(raw string) (header, claims, []byte, []byte, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return header{}, claims{}, nil, nil, ErrInvalid
	}
	decode := func(s string) ([]byte, error) { return base64.RawURLEncoding.Strict().DecodeString(s) }
	hb, e := decode(parts[0])
	if e != nil {
		return header{}, claims{}, nil, nil, e
	}
	pb, e := decode(parts[1])
	if e != nil {
		return header{}, claims{}, nil, nil, e
	}
	sig, e := decode(parts[2])
	if e != nil || len(sig) == 0 {
		return header{}, claims{}, nil, nil, ErrInvalid
	}
	var h header
	var c claims
	if strict(hb, &h) != nil || strict(pb, &c) != nil {
		return header{}, claims{}, nil, nil, ErrInvalid
	}
	return h, c, []byte(parts[0] + "." + parts[1]), sig, nil
}
func strict(data []byte, target any) error {
	if err := rejectDuplicateKeys(data); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if err := d.Decode(target); err != nil {
		return err
	}
	if err := d.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func rejectDuplicateKeys(data []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	if err := parseJSONValue(decoder); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return ErrInvalid
	}
	return nil
}

func parseJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return err
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalid
			}
			if _, exists := seen[key]; exists {
				return ErrInvalid
			}
			seen[key] = struct{}{}
			if err := parseJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalid
		}
	case '[':
		for decoder.More() {
			if err := parseJSONValue(decoder); err != nil {
				return err
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}
func verify(key crypto.PublicKey, alg keyring.Algorithm, input, sig []byte) error {
	switch alg {
	case keyring.AlgorithmEdDSA:
		public, ok := key.(ed25519.PublicKey)
		if !ok || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, input, sig) {
			return ErrInvalid
		}
		return nil
	case keyring.AlgorithmRS256:
		public, ok := key.(*rsa.PublicKey)
		if !ok || public.N.BitLen() < 2048 {
			return ErrInvalid
		}
		digest := sha256.Sum256(input)
		return rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], sig)
	default:
		return ErrInvalid
	}
}
func contains(v []string, target string) bool {
	for _, x := range v {
		if x == target {
			return true
		}
	}
	return false
}
