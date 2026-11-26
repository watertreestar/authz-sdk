package embedded

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"

	"github.com/watertreestar/authz-sdk/ticket"
)

type Handshake struct {
	FrameID   string
	Verifier  string
	Challenge string
}

// NewHandshake is useful for a host-driven flow. Browser frames generate the
// same 32 random bytes with Web Crypto and keep the verifier in frame memory.
func NewHandshake() (Handshake, error) {
	id, err := ticket.RandomID()
	if err != nil {
		return Handshake{}, err
	}
	var b [32]byte
	if _, err = rand.Read(b[:]); err != nil {
		return Handshake{}, err
	}
	v := base64.RawURLEncoding.EncodeToString(b[:])
	return Handshake{FrameID: id, Verifier: v, Challenge: ticket.Hash(v)}, nil
}
func validChallenge(c string) bool {
	b, e := base64.RawURLEncoding.Strict().DecodeString(c)
	return e == nil && len(b) == 32 && base64.RawURLEncoding.EncodeToString(b) == c
}
func verifyChallenge(c, v string) bool {
	return validChallenge(v) && validChallenge(c) && subtle.ConstantTimeCompare([]byte(ticket.Hash(v)), []byte(c)) == 1
}
