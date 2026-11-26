package loginflow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
	"unicode"

	root "github.com/watertreestar/authz-sdk"
	"github.com/watertreestar/authz-sdk/authn/lifetime"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oidc"
)

// LoginProof is a trusted, locally consumable authorization record produced
// AFTER host password/Passkey/OAuth verification. Do not decode it from HTTP.
// External ceremony consumption is not magically transactional: the host mints
// this internal record and atomically consumes it with the login instead.
// Scope/audience and evidence are approved facts, not caller-requested grants.
type LoginProof struct {
	ID                             string
	Scope                          loginstate.Scope
	AppID, ClientID, PlatformClass string
	Version, AuthVersion           uint64
	ExpiresAt                      time.Time
	AuthenticatedAt                time.Time
	Methods                        []string
	Assurance                      int
	Scopes, Audience               []string
	Consumed                       bool
	RememberMe                     bool // approved by the host when issuing this proof
}

func cloneProofs(values []LoginProof) []LoginProof {
	out := append([]LoginProof(nil), values...)
	for i := range out {
		out[i].Methods = append([]string(nil), out[i].Methods...)
		out[i].Scopes = append([]string(nil), out[i].Scopes...)
		out[i].Audience = append([]string(nil), out[i].Audience...)
	}
	return out
}

// LoginPolicy is authoritative app policy protected by ClientPolicyVersion.
// Admission rules cover all platform groups, not just groups matching the new
// login, so removing a victim also guards groups to which only that victim belongs.
type LoginPolicy struct {
	Lifetime   lifetime.ResolvedPolicy
	Rules      []AdmissionRule
	RememberMe *lifetime.RememberMePolicy // nil preserves ordinary login; remembered login is disabled
}

// LoginSnapshot is a coherent, per-subject transaction snapshot. Sessions,
// Refresh and Tokens use whole-snapshot CAS keys specified below; hosts MUST
// use the same keys for other writers. Roots/proofs/groups are part of this
// atomic namespace. A partial list of roots does not satisfy this contract.
type LoginSnapshot struct {
	Scope        loginstate.Scope
	Security     loginstate.SecurityState
	Policy       LoginPolicy
	Sessions     session.State
	Refresh      refresh.State
	Tokens       oidc.TokenState
	SessionRoots []loginstate.SessionRoot
	FamilyRoots  []loginstate.FamilyRoot
	Groups       []AdmissionGroupState
	Proof        LoginProof
}

const (
	AccountGuardID  = "account"
	SessionsGuardID = "sessions"
	FamiliesGuardID = "families"
	TokensGuardID   = "tokens"
)

// Composite keys use JSON tuples rather than delimiter concatenation.
func ClientPolicyGuardID(app, client string) string {
	b, _ := json.Marshal([]string{app, client})
	return string(b)
}
func AdmissionGuardID(app, rule string) string {
	b, _ := json.Marshal([]string{app, rule})
	return string(b)
}

type LoginDependencies struct {
	Issuer    root.TokenIssuer
	Committer Committer
	Refresh   *refresh.Machine
	Clock     func() time.Time
}

type LoginRequest struct {
	OperationID        string
	RequestFingerprint string // canonical host request SHA-256; never raw secrets
	SessionID          string // trusted CSPRNG ID supplied by host, never chosen by client
	TokenID            string // trusted CSPRNG jti supplied by host
	ActorID            string
}

// LoginCandidate contains a secret ONLY in private request-local memory. It
// cannot publish it. Finalize and CommitAndPublishLogin are the only release path.
// Access can be passed to a trusted issuer; Plan returns a non-secret clone.
type LoginCandidate struct {
	plan             Plan
	access           loginstate.Access
	refreshPlaintext string
}

func (c *LoginCandidate) Access() loginstate.Access {
	if c == nil {
		return loginstate.Access{}
	}
	return c.access.Clone()
}
func (c *LoginCandidate) Plan() Plan {
	if c == nil {
		return Plan{}
	}
	return c.plan.Clone()
}

func canonicalID(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}
func uniqueIDs(values []string) bool {
	seen := map[string]bool{}
	for _, s := range values {
		if !canonicalID(s) || seen[s] {
			return false
		}
		seen[s] = true
	}
	return true
}
func planDigest(p Plan) (string, error) {
	data, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// DigestPlan hashes the full finalized plan (including mutations and events).
// Its canonical JSON encoding is part of this version's host adapter contract.
func DigestPlan(p Plan) (string, error) {
	if err := p.Metadata.Validate(); err != nil {
		return "", err
	}
	// Normalize the same way as the isolated plan passed to Committer so nil
	// versus empty slices cannot change the receipt digest in no-op revocations.
	return planDigest(p.Clone())
}
