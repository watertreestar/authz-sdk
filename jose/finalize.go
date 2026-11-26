package jose

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// FinalizedAccess is non-secret tracking metadata. It does not mean committed
// and MUST be persisted atomically with the lifecycle plan before publication.
type FinalizedAccess struct {
	Access loginstate.Access
	Digest string
}

// FinalizeUserAccess verifies that a trusted issuer's actual returned identity
// and serialized token payload match a fully specified issuance candidate.
// expected includes issuer-assigned jti/iat/nbf/exp: planners must fix these
// before signing. This function is NOT signature verification; only call it on
// the result of a trusted TokenIssuer, never arbitrary client-supplied tokens.
func FinalizeUserAccess(expected loginstate.Access, issued root.IssuedToken) (FinalizedAccess, error) {
	actual := userAccess(issued.Identity)
	if expected.Match(actual) != nil || validateUserProfile(issued.Identity, true) != nil {
		return FinalizedAccess{}, ErrInvalidClaims
	}
	parts := strings.Split(issued.Value, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return FinalizedAccess{}, ErrMalformedToken
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(parts[1])
	if err != nil {
		return FinalizedAccess{}, ErrMalformedToken
	}
	var wire wireClaims
	if err := strictJSON(data, &wire); err != nil {
		return FinalizedAccess{}, ErrMalformedToken
	}
	decoded := identityFromWire(wire)
	// Compare the entire canonical claim projection, not just the binding. This
	// also rejects changed actor, attributes, nonce and mixed-profile additions.
	left, err := json.Marshal(wireFromIdentity(issued.Identity))
	if err != nil {
		return FinalizedAccess{}, ErrInvalidClaims
	}
	right, err := json.Marshal(wireFromIdentity(decoded))
	if err != nil || string(left) != string(right) || validateUserProfile(decoded, true) != nil || expected.Match(userAccess(decoded)) != nil {
		return FinalizedAccess{}, ErrInvalidClaims
	}
	digest := sha256.Sum256([]byte(issued.Value))
	return FinalizedAccess{Access: actual.Clone(), Digest: base64.RawURLEncoding.EncodeToString(digest[:])}, nil
}
