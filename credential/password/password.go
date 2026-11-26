// Package password provides bounded Argon2id password hashing and verification.
// It performs no user lookup or persistence.
package password

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"

	"github.com/watertreestar/authz-sdk/credential"
	"github.com/watertreestar/authz-sdk/sdkerr"

	"golang.org/x/crypto/argon2"
)

const Scheme = "argon2id"

var (
	ErrMalformedVerifier = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassUnauthenticated, "malformed password verifier")
	ErrInvalidParameters = sdkerr.New(sdkerr.CodeCredentialInvalid, sdkerr.ClassInvalidArgument, "invalid argon2id parameters")
	ErrPepperUnavailable = sdkerr.New(sdkerr.CodeCredentialUnavailable, sdkerr.ClassUnavailable, "password pepper unavailable")
)

type Params struct {
	Memory      uint32
	Iterations  uint32
	Parallelism uint8
	SaltLength  uint32
	KeyLength   uint32
}

var DefaultParams = Params{
	Memory:      64 * 1024,
	Iterations:  3,
	Parallelism: 2,
	SaltLength:  16,
	KeyLength:   32,
}

var MaximumParams = Params{
	Memory:      256 * 1024,
	Iterations:  10,
	Parallelism: 16,
	SaltLength:  64,
	KeyLength:   64,
}

type Pepper struct {
	ID    string
	Value []byte
}

type PepperProvider interface {
	ActivePepper(context.Context) (Pepper, error)
	PepperByID(context.Context, string) (Pepper, error)
}

type Hasher struct {
	params     Params
	peppers    PepperProvider
	unpeppered bool
}

type Result struct {
	Valid       bool
	NeedsRehash bool
}

func NewHasher(params Params, peppers PepperProvider) (*Hasher, error) {
	if peppers == nil {
		return nil, sdkerr.ErrInvalidConfiguration
	}
	if err := validateParams(params); err != nil {
		return nil, err
	}
	return &Hasher{params: params, peppers: peppers}, nil
}

// NewUnpepperedHasher is explicit because a host-provided pepper is preferred.
func NewUnpepperedHasher(params Params) (*Hasher, error) {
	if err := validateParams(params); err != nil {
		return nil, err
	}
	return &Hasher{params: params, unpeppered: true}, nil
}

func (h *Hasher) Hash(ctx context.Context, password []byte) (credential.Verifier, error) {
	if len(password) == 0 {
		return credential.Verifier{}, sdkerr.ErrInvalidArgument
	}
	pepper, err := h.activePepper(ctx)
	if err != nil {
		return credential.Verifier{}, err
	}
	salt := make([]byte, h.params.SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return credential.Verifier{}, fmt.Errorf("generate password salt: %w", err)
	}
	key := derive(password, pepper.Value, salt, h.params)
	defer clear(key)
	encoded := encode(h.params, pepper.ID, salt, key)
	return credential.Verifier{Scheme: Scheme, KeyID: pepper.ID, Value: encoded}, nil
}

func (h *Hasher) Verify(ctx context.Context, password []byte, verifier credential.Verifier) (Result, error) {
	if verifier.Scheme != Scheme {
		return Result{}, ErrMalformedVerifier
	}
	parsed, err := parse(verifier.Value)
	if err != nil {
		return Result{}, err
	}
	pepper, err := h.pepperFor(ctx, parsed.pepperID)
	if err != nil {
		return Result{}, err
	}
	actual := derive(password, pepper.Value, parsed.salt, parsed.params)
	defer clear(actual)
	valid := subtle.ConstantTimeCompare(actual, parsed.key) == 1
	if !valid {
		return Result{Valid: false}, nil
	}
	needs, err := h.needsRehash(ctx, parsed)
	if err != nil {
		return Result{}, err
	}
	return Result{Valid: true, NeedsRehash: needs}, nil
}

func (h *Hasher) NeedsRehash(ctx context.Context, verifier credential.Verifier) (bool, error) {
	if verifier.Scheme != Scheme {
		return false, ErrMalformedVerifier
	}
	parsed, err := parse(verifier.Value)
	if err != nil {
		return false, err
	}
	return h.needsRehash(ctx, parsed)
}

func (h *Hasher) needsRehash(ctx context.Context, parsed parsedVerifier) (bool, error) {
	if parsed.params != h.params {
		return true, nil
	}
	if h.unpeppered {
		return parsed.pepperID != "", nil
	}
	active, err := h.activePepper(ctx)
	if err != nil {
		return false, err
	}
	return parsed.pepperID != active.ID, nil
}

func (h *Hasher) activePepper(ctx context.Context) (Pepper, error) {
	if h.unpeppered {
		return Pepper{}, nil
	}
	pepper, err := h.peppers.ActivePepper(ctx)
	return validatePepper(pepper, err)
}

func (h *Hasher) pepperFor(ctx context.Context, id string) (Pepper, error) {
	if id == "" {
		return Pepper{}, nil
	}
	if h.peppers == nil {
		return Pepper{}, ErrPepperUnavailable
	}
	pepper, err := h.peppers.PepperByID(ctx, id)
	pepper, err = validatePepper(pepper, err)
	if err == nil && pepper.ID != id {
		return Pepper{}, ErrPepperUnavailable
	}
	return pepper, err
}

func validatePepper(pepper Pepper, err error) (Pepper, error) {
	if err != nil || strings.TrimSpace(pepper.ID) == "" || len(pepper.Value) < 16 {
		return Pepper{}, ErrPepperUnavailable
	}
	return pepper, nil
}

func validateParams(params Params) error {
	if params.Memory < 8*1024 || params.Memory > MaximumParams.Memory ||
		params.Iterations < 1 || params.Iterations > MaximumParams.Iterations ||
		params.Parallelism < 1 || params.Parallelism > MaximumParams.Parallelism ||
		params.SaltLength < 16 || params.SaltLength > MaximumParams.SaltLength ||
		params.KeyLength < 16 || params.KeyLength > MaximumParams.KeyLength {
		return ErrInvalidParameters
	}
	return nil
}

func derive(password, pepper, salt []byte, params Params) []byte {
	input := append([]byte(nil), password...)
	if len(pepper) > 0 {
		mac := hmac.New(sha256.New, pepper)
		_, _ = mac.Write(password)
		clear(input)
		input = mac.Sum(nil)
	}
	defer clear(input)
	return argon2.IDKey(input, salt, params.Iterations, params.Memory, params.Parallelism, params.KeyLength)
}

func encode(params Params, pepperID string, salt, key []byte) string {
	pepperPart := "-"
	if pepperID != "" {
		pepperPart = base64.RawURLEncoding.EncodeToString([]byte(pepperID))
	}
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s$%s",
		argon2.Version,
		params.Memory,
		params.Iterations,
		params.Parallelism,
		pepperPart,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	)
}

type parsedVerifier struct {
	params   Params
	pepperID string
	salt     []byte
	key      []byte
}

func parse(encoded string) (parsedVerifier, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 7 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != fmt.Sprintf("v=%d", argon2.Version) {
		return parsedVerifier{}, ErrMalformedVerifier
	}
	params, err := parseParams(parts[3])
	if err != nil {
		return parsedVerifier{}, err
	}
	pepperID := ""
	if parts[4] != "-" {
		decoded, err := base64.RawURLEncoding.Strict().DecodeString(parts[4])
		if err != nil || len(decoded) == 0 || len(decoded) > 128 {
			return parsedVerifier{}, ErrMalformedVerifier
		}
		pepperID = string(decoded)
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(salt) < 16 || len(salt) > int(MaximumParams.SaltLength) {
		return parsedVerifier{}, ErrMalformedVerifier
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[6])
	if err != nil || len(key) < 16 || len(key) > int(MaximumParams.KeyLength) {
		return parsedVerifier{}, ErrMalformedVerifier
	}
	params.SaltLength = uint32(len(salt))
	params.KeyLength = uint32(len(key))
	return parsedVerifier{params: params, pepperID: pepperID, salt: salt, key: key}, nil
}

func parseParams(encoded string) (Params, error) {
	parts := strings.Split(encoded, ",")
	if len(parts) != 3 {
		return Params{}, ErrMalformedVerifier
	}
	values := make(map[string]uint64, 3)
	for _, part := range parts {
		pair := strings.SplitN(part, "=", 2)
		if len(pair) != 2 {
			return Params{}, ErrMalformedVerifier
		}
		if pair[0] != "m" && pair[0] != "t" && pair[0] != "p" {
			return Params{}, ErrMalformedVerifier
		}
		value, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return Params{}, ErrMalformedVerifier
		}
		if _, duplicate := values[pair[0]]; duplicate {
			return Params{}, ErrMalformedVerifier
		}
		values[pair[0]] = value
	}
	if len(values) != 3 || values["p"] > 255 {
		return Params{}, ErrMalformedVerifier
	}
	params := Params{
		Memory:      uint32(values["m"]),
		Iterations:  uint32(values["t"]),
		Parallelism: uint8(values["p"]),
	}
	if params.Memory < 8*1024 || params.Memory > MaximumParams.Memory ||
		params.Iterations < 1 || params.Iterations > MaximumParams.Iterations ||
		params.Parallelism < 1 || params.Parallelism > MaximumParams.Parallelism {
		return Params{}, ErrInvalidParameters
	}
	return params, nil
}
