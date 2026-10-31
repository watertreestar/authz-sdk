package example_test

import (
	authorization "authz-sdk/authz"
	resourcecore "authz-sdk/resource"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sync"
	"time"

	core "authz-sdk"
	"authz-sdk/authn"
	"authz-sdk/credential"
	"authz-sdk/credential/apikey"

	passwordcrypto "authz-sdk/credential/password"
	"authz-sdk/keyring"
)

type memoryKeyStore struct {
	metadata keyring.Key
	private  ed25519.PrivateKey
}

func newMemoryKeyStore(now time.Time) memoryKeyStore {
	seed := sha256.Sum256([]byte("authz-sdk example signing key"))
	private := ed25519.NewKeyFromSeed(seed[:])
	return memoryKeyStore{
		metadata: keyring.Key{
			ID: "example-key", Issuer: "https://issuer.example", Algorithm: keyring.AlgorithmEdDSA,
			Status: keyring.StatusActive, NotBefore: now.Add(-time.Hour), SignUntil: now.Add(24 * time.Hour), VerifyUntil: now.Add(48 * time.Hour),
		},
		private: private,
	}
}

func (s memoryKeyStore) ActiveSigningKey(context.Context, string) (keyring.Key, crypto.Signer, error) {
	return s.metadata, s.private, nil
}

func (s memoryKeyStore) ResolveVerificationKey(_ context.Context, issuer, id, algorithm string) (keyring.Key, crypto.PublicKey, error) {
	if issuer != s.metadata.Issuer || id != s.metadata.ID || algorithm != string(s.metadata.Algorithm) {
		return keyring.Key{}, nil, errors.New("key not found")
	}
	return s.metadata, s.private.Public(), nil
}

type allowAuthorizer struct{}

func (allowAuthorizer) Authorize(_ context.Context, subject authn.Principal, permission string, resource resourcecore.Resource) (authorization.Decision, error) {
	if subject.ID == "" || subject.TenantID == "" || permission == "" || resource.ID == "" {
		return authorization.Decision{Effect: authorization.EffectDeny, Source: "example"}, nil
	}
	return authorization.Decision{Effect: authorization.EffectAllow, Reason: "example policy allowed", Source: "example"}, nil
}

type staticAuthenticationManager struct{ result authn.AuthResult }

func (m staticAuthenticationManager) Authenticate(context.Context, authn.AuthRequest) authn.AuthResult {
	return m.result
}

type refreshDigestKeys struct{ value []byte }

func newRefreshDigestKeys() refreshDigestKeys {
	return refreshDigestKeys{value: []byte("0123456789abcdef0123456789abcdef")}
}

type memoryPepperStore struct {
	active string
	values map[string][]byte
}

func (p *memoryPepperStore) ActivePepper(context.Context) (passwordcrypto.Pepper, error) {
	value, ok := p.values[p.active]
	if !ok {
		return passwordcrypto.Pepper{}, passwordcrypto.ErrPepperUnavailable
	}
	return passwordcrypto.Pepper{ID: p.active, Value: append([]byte(nil), value...)}, nil
}

func (p *memoryPepperStore) PepperByID(_ context.Context, id string) (passwordcrypto.Pepper, error) {
	value, ok := p.values[id]
	if !ok {
		return passwordcrypto.Pepper{}, passwordcrypto.ErrPepperUnavailable
	}
	return passwordcrypto.Pepper{ID: id, Value: append([]byte(nil), value...)}, nil
}

type memoryCredentialResolver struct{ state credential.State }

func (r *memoryCredentialResolver) ResolveCredential(_ context.Context, kind credential.Kind, publicID string) (credential.Record, error) {
	for _, record := range r.state.Records {
		if record.Kind == kind && record.PublicID == publicID {
			return record, nil
		}
	}
	return credential.Record{}, credential.ErrCredentialMissing
}

type memoryClientResolver struct{ clients map[string]core.Client }

func (r memoryClientResolver) ResolveClient(_ context.Context, id string) (core.Client, error) {
	client, ok := r.clients[id]
	if !ok {
		return core.Client{}, core.ErrInvalidClient
	}
	return client, nil
}

func (k refreshDigestKeys) ActiveDigestKey(context.Context) (apikey.DigestKey, error) {
	return apikey.DigestKey{ID: "refresh-key", Value: append([]byte(nil), k.value...)}, nil
}

func (k refreshDigestKeys) DigestKeyByID(_ context.Context, id string) (apikey.DigestKey, error) {
	if id != "refresh-key" {
		return apikey.DigestKey{}, errors.New("key not found")
	}
	return k.ActiveDigestKey(context.Background())
}

type hmacProvider struct {
	key  []byte
	now  time.Time
	mu   sync.Mutex
	used map[string]struct{}
}

func newHMACProvider(now time.Time) *hmacProvider {
	return &hmacProvider{key: []byte("example hmac key with at least 32 bytes"), now: now, used: make(map[string]struct{})}
}

func (p *hmacProvider) sign(request authn.HMACRequest) string {
	canonical, err := json.Marshal(request)
	if err != nil {
		panic(err)
	}
	mac := hmac.New(sha256.New, p.key)
	_, _ = mac.Write(canonical)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (p *hmacProvider) VerifyHMAC(_ context.Context, request authn.HMACRequest, canonical []byte, signature string) (authn.HMACIdentity, error) {
	mac := hmac.New(sha256.New, p.key)
	_, _ = mac.Write(canonical)
	want := mac.Sum(nil)
	got, err := base64.RawURLEncoding.DecodeString(signature)
	if err != nil || subtle.ConstantTimeCompare(got, want) != 1 || request.KeyID != "service-key" {
		return authn.HMACIdentity{}, authn.ErrInvalidCredentials
	}
	return authn.HMACIdentity{
		Principal:    authn.Principal{Type: authn.PrincipalService, ID: "service-1", TenantID: "tenant-1"},
		CredentialID: "service-key", Provider: "example", Assurance: 2,
	}, nil
}

func (p *hmacProvider) UseHMACNonce(_ context.Context, keyID, nonce string, _ time.Time) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := keyID + ":" + nonce
	if _, ok := p.used[key]; ok {
		return false, nil
	}
	p.used[key] = struct{}{}
	return true, nil
}

func sha256Digest(value []byte) string {
	sum := sha256.Sum256(value)
	return "sha256:" + base64ToHex(sum[:])
}

func base64ToHex(value []byte) string {
	const alphabet = "0123456789abcdef"
	out := make([]byte, len(value)*2)
	for i, b := range value {
		out[i*2] = alphabet[b>>4]
		out[i*2+1] = alphabet[b&0x0f]
	}
	return string(out)
}
