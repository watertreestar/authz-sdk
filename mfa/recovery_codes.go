package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

type DigestKeyProvider interface {
	DigestKey(context.Context, string) ([]byte, error)
}
type RecoveryCode struct {
	ID     string    `json:"id"`
	KeyID  string    `json:"key_id"`
	Digest string    `json:"digest"`
	UsedAt time.Time `json:"used_at,omitempty"`
}
type RecoveryCodeSet struct {
	ID        string         `json:"id"`
	TenantID  string         `json:"tenant_id"`
	AccountID string         `json:"account_id"`
	Codes     []RecoveryCode `json:"codes"`
	RevokedAt time.Time      `json:"revoked_at,omitempty"`
	Version   uint64         `json:"version"`
}

func DigestRecoveryCode(raw string, key []byte) string {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(strings.TrimSpace(raw)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func ConsumeRecoveryCode(ctx context.Context, set RecoveryCodeSet, raw string, keys DigestKeyProvider, now time.Time) (RecoveryCodeSet, string, error) {
	if keys == nil || strings.TrimSpace(raw) == "" || !set.RevokedAt.IsZero() {
		return set, "", ErrInvalid
	}
	out := set
	out.Codes = append([]RecoveryCode(nil), set.Codes...)
	for i, code := range out.Codes {
		if !code.UsedAt.IsZero() {
			continue
		}
		key, err := keys.DigestKey(ctx, code.KeyID)
		if err != nil || len(key) < 32 {
			continue
		}
		actual := DigestRecoveryCode(raw, key)
		if subtle.ConstantTimeCompare([]byte(actual), []byte(code.Digest)) == 1 {
			out.Codes[i].UsedAt = now
			out.Version++
			return out, code.ID, nil
		}
	}
	return set, "", sdkerr.New(sdkerr.CodeRecoveryInvalid, sdkerr.ClassUnauthenticated, "invalid recovery code")
}
func RevokeRecoveryCodes(set RecoveryCodeSet, now time.Time) (RecoveryCodeSet, error) {
	if !set.RevokedAt.IsZero() {
		return set, ErrInvalid
	}
	out := set
	out.Codes = append([]RecoveryCode(nil), set.Codes...)
	out.RevokedAt = now
	out.Version++
	return out, nil
}
