// Package apikey generates and verifies opaque API keys and client secrets.
// It retains only keyed digests in credential records.
package apikey

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

const (
	Scheme             = "hmac-sha256"
	APIKeyPrefix       = "ak"
	ClientSecretPrefix = "cs"
)

var (
	ErrInvalidKey     = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassUnauthenticated, "invalid opaque credential")
	ErrKeyUnavailable = sdkerr.New(sdkerr.CodeCredentialUnavailable, sdkerr.ClassUnavailable, "digest key unavailable")
)

type DigestKey struct {
	ID    string
	Value []byte
}

type DigestKeyProvider interface {
	ActiveDigestKey(context.Context) (DigestKey, error)
	DigestKeyByID(context.Context, string) (DigestKey, error)
}

type Issued struct {
	Plaintext string
	Record    credential.Record
}

type Generator struct {
	prefix string
	kind   credential.Kind
	keys   DigestKeyProvider
	random io.Reader
}

func NewAPIKeyGenerator(keys DigestKeyProvider) (*Generator, error) {
	return newGenerator(APIKeyPrefix, credential.KindAPIKey, keys)
}

func NewClientSecretGenerator(keys DigestKeyProvider) (*Generator, error) {
	return newGenerator(ClientSecretPrefix, credential.KindClientSecret, keys)
}

func newGenerator(prefix string, kind credential.Kind, keys DigestKeyProvider) (*Generator, error) {
	if keys == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &Generator{prefix: prefix, kind: kind, keys: keys, random: rand.Reader}, nil
}

func (g *Generator) Generate(ctx context.Context, recordID string, subject credential.SubjectRef, expiresAt time.Time) (Issued, error) {
	if strings.TrimSpace(recordID) == "" || strings.TrimSpace(subject.ID) == "" {
		return Issued{}, sdkerr.ErrInvalidArgument
	}
	key, err := g.keys.ActiveDigestKey(ctx)
	if err := validateDigestKey(key, err); err != nil {
		return Issued{}, err
	}
	publicBytes := make([]byte, 12)
	secretBytes := make([]byte, 32)
	if _, err := io.ReadFull(g.random, publicBytes); err != nil {
		return Issued{}, fmt.Errorf("generate public id: %w", err)
	}
	if _, err := io.ReadFull(g.random, secretBytes); err != nil {
		return Issued{}, fmt.Errorf("generate secret: %w", err)
	}
	defer clear(secretBytes)
	publicID := base64.RawURLEncoding.EncodeToString(publicBytes)
	plain := strings.Join([]string{g.prefix, publicID, base64.RawURLEncoding.EncodeToString(secretBytes)}, "_")
	digest := digest(plain, key.Value)
	record := credential.Record{
		ID:        recordID,
		Kind:      g.kind,
		Subject:   subject,
		PublicID:  publicID,
		Verifier:  credential.Verifier{Scheme: Scheme, KeyID: key.ID, Value: base64.RawURLEncoding.EncodeToString(digest)},
		Status:    credential.StatusActive,
		ExpiresAt: expiresAt,
	}
	clear(digest)
	return Issued{Plaintext: plain, Record: record}, nil
}

func Verify(ctx context.Context, raw string, record credential.Record, keys DigestKeyProvider, now time.Time) error {
	prefix, publicID, err := parse(raw)
	if err != nil || publicID != record.PublicID || prefixForKind(record.Kind) != prefix {
		return ErrInvalidKey
	}
	if record.Status != credential.StatusActive || (!record.ExpiresAt.IsZero() && !now.Before(record.ExpiresAt)) {
		return ErrInvalidKey
	}
	if record.Verifier.Scheme != Scheme || record.Verifier.KeyID == "" || record.Verifier.Value == "" || keys == nil {
		return ErrInvalidKey
	}
	expected, err := base64.RawURLEncoding.Strict().DecodeString(record.Verifier.Value)
	if err != nil || len(expected) != sha256.Size {
		return ErrInvalidKey
	}
	key, keyErr := keys.DigestKeyByID(ctx, record.Verifier.KeyID)
	if err := validateDigestKey(key, keyErr); err != nil {
		return err
	}
	actual := digest(raw, key.Value)
	defer clear(actual)
	if subtle.ConstantTimeCompare(actual, expected) != 1 {
		return ErrInvalidKey
	}
	return nil
}

func PublicID(raw string) (string, error) {
	_, publicID, err := parse(raw)
	return publicID, err
}

type RecordResolver interface {
	ResolveCredential(context.Context, credential.Kind, string) (credential.Record, error)
}

type APIKeyVerifier struct {
	records   RecordResolver
	keys      DigestKeyProvider
	now       func() time.Time
	assurance int
}

func NewAPIKeyVerifier(records RecordResolver, keys DigestKeyProvider, assurance int) (*APIKeyVerifier, error) {
	if records == nil || keys == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if assurance < 0 {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &APIKeyVerifier{records: records, keys: keys, now: time.Now, assurance: assurance}, nil
}

func (v *APIKeyVerifier) VerifyAPIKey(ctx context.Context, raw string) (authn.APIKeyIdentity, error) {
	prefix, publicID, err := parse(raw)
	if err != nil || prefix != APIKeyPrefix {
		return authn.APIKeyIdentity{}, authn.ErrInvalidCredentials
	}
	record, err := v.records.ResolveCredential(ctx, credential.KindAPIKey, publicID)
	if err != nil {
		if errors.Is(err, authn.ErrAuthenticationUnavailable) {
			return authn.APIKeyIdentity{}, err
		}
		return authn.APIKeyIdentity{}, authn.ErrInvalidCredentials
	}
	if err := Verify(ctx, raw, record, v.keys, v.now()); err != nil {
		if errors.Is(err, ErrKeyUnavailable) {
			return authn.APIKeyIdentity{}, authn.ErrAuthenticationUnavailable
		}
		return authn.APIKeyIdentity{}, authn.ErrInvalidCredentials
	}
	principalType := authn.PrincipalType(record.Subject.Type)
	return authn.APIKeyIdentity{
		Principal:            authn.Principal{Type: principalType, ID: record.Subject.ID, TenantID: record.Subject.TenantID},
		CredentialID:         record.ID,
		ScopeUnrestricted:    record.ScopeUnrestricted,
		Scopes:               append([]string(nil), record.Scopes...),
		AudienceUnrestricted: record.AudienceUnrestricted,
		Audience:             append([]string(nil), record.Audience...),
		ExpiresAt:            record.ExpiresAt,
		Assurance:            v.assurance,
	}, nil
}

type ClientResolver interface {
	ResolveClient(context.Context, string) (root.Client, error)
}

type ClientCredentialVerifier struct {
	records RecordResolver
	clients ClientResolver
	keys    DigestKeyProvider
	now     func() time.Time
}

func NewClientCredentialVerifier(records RecordResolver, clients ClientResolver, keys DigestKeyProvider) (*ClientCredentialVerifier, error) {
	if records == nil || clients == nil || keys == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	return &ClientCredentialVerifier{records: records, clients: clients, keys: keys, now: time.Now}, nil
}

func (v *ClientCredentialVerifier) VerifyClientCredential(ctx context.Context, input root.ClientCredential) (root.Client, error) {
	if input.Type != "" && input.Type != string(credential.KindClientSecret) {
		return root.Client{}, root.ErrInvalidClientCredentials
	}
	prefix, publicID, err := parse(input.Value)
	if err != nil || prefix != ClientSecretPrefix {
		return root.Client{}, root.ErrInvalidClientCredentials
	}
	record, err := v.records.ResolveCredential(ctx, credential.KindClientSecret, publicID)
	if err != nil || record.Subject.Type != credential.SubjectService || (input.ClientID != "" && input.ClientID != record.Subject.ID) {
		return root.Client{}, root.ErrInvalidClientCredentials
	}
	if err := Verify(ctx, input.Value, record, v.keys, v.now()); err != nil {
		return root.Client{}, root.ErrInvalidClientCredentials
	}
	client, err := v.clients.ResolveClient(ctx, record.Subject.ID)
	if err != nil || client.ID != record.Subject.ID || client.TenantID != record.Subject.TenantID {
		return root.Client{}, root.ErrInvalidClientCredentials
	}
	return client, nil
}

func parse(raw string) (prefix, publicID string, err error) {
	if len(raw) > 256 || strings.TrimSpace(raw) != raw {
		return "", "", ErrInvalidKey
	}
	const publicLength = 16 // 12 raw bytes in unpadded base64url.
	if len(raw) < 3+publicLength+1 || raw[2] != '_' || raw[3+publicLength] != '_' {
		return "", "", ErrInvalidKey
	}
	prefix = raw[:2]
	if prefix != APIKeyPrefix && prefix != ClientSecretPrefix {
		return "", "", ErrInvalidKey
	}
	publicID = raw[3 : 3+publicLength]
	secretPart := raw[3+publicLength+1:]
	publicBytes, err := base64.RawURLEncoding.Strict().DecodeString(publicID)
	if err != nil || len(publicBytes) != 12 {
		return "", "", ErrInvalidKey
	}
	secret, err := base64.RawURLEncoding.Strict().DecodeString(secretPart)
	if err != nil || len(secret) != 32 {
		return "", "", ErrInvalidKey
	}
	clear(secret)
	return prefix, publicID, nil
}

func prefixForKind(kind credential.Kind) string {
	switch kind {
	case credential.KindAPIKey:
		return APIKeyPrefix
	case credential.KindClientSecret:
		return ClientSecretPrefix
	default:
		return ""
	}
}

func validateDigestKey(key DigestKey, err error) error {
	if err != nil || strings.TrimSpace(key.ID) == "" || len(key.Value) < 32 {
		return ErrKeyUnavailable
	}
	return nil
}

func digest(raw string, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(raw))
	return mac.Sum(nil)
}
