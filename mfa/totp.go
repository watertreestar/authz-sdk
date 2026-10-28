package mfa

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"strconv"
	"time"
)

type SecretProvider interface {
	TOTPSecret(context.Context, string) ([]byte, error)
}
type SecretProviderFunc func(context.Context, string) ([]byte, error)

func (f SecretProviderFunc) TOTPSecret(ctx context.Context, ref string) ([]byte, error) {
	return f(ctx, ref)
}

func normalizeTOTP(p TOTPParameters) (TOTPParameters, error) {
	if p.Digits == 0 {
		p.Digits = 6
	}
	if p.Period == 0 {
		p.Period = 30
	}
	if p.Algorithm == "" {
		p.Algorithm = "SHA1"
	}
	if p.Skew == 0 {
		p.Skew = 1
	}
	if (p.Digits != 6 && p.Digits != 8) || p.Period < 15 || p.Period > 120 || p.Skew > 5 {
		return p, ErrInvalid
	}
	switch p.Algorithm {
	case "SHA1", "SHA256", "SHA512":
	default:
		return p, ErrInvalid
	}
	return p, nil
}

func verifyTOTP(secret []byte, code string, at time.Time, p TOTPParameters, after int64) (int64, bool) {
	if len(secret) < 16 || len(code) != p.Digits {
		return 0, false
	}
	if _, err := strconv.Atoi(code); err != nil {
		return 0, false
	}
	step := at.Unix() / int64(p.Period)
	for offset := -int64(p.Skew); offset <= int64(p.Skew); offset++ {
		candidate := step + offset
		if candidate <= after {
			continue
		}
		expected := totpCode(secret, uint64(candidate), p)
		if hmac.Equal([]byte(expected), []byte(code)) {
			return candidate, true
		}
	}
	return 0, false
}

func totpCode(secret []byte, counter uint64, p TOTPParameters) string {
	var factory func() hash.Hash
	switch p.Algorithm {
	case "SHA256":
		factory = sha256.New
	case "SHA512":
		factory = sha512.New
	default:
		factory = sha1.New
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(factory, secret)
	_, _ = mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	value := (uint32(sum[offset])&0x7f)<<24 | (uint32(sum[offset+1])&0xff)<<16 | (uint32(sum[offset+2])&0xff)<<8 | (uint32(sum[offset+3]) & 0xff)
	mod := uint32(1000000)
	if p.Digits == 8 {
		mod = 100000000
	}
	return fmt.Sprintf("%0*d", p.Digits, value%mod)
}
