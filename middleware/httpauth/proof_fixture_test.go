package httpauth

import (
	"github.com/watertreestar/authz-sdk/authn"
	"time"
)

func authenticatedProof(principal authn.Principal, method authn.AuthMethod, assurance int) authn.AuthResult {
	return authn.AuthenticatedContext(authn.SecurityContext{Principal: principal, Credential: authn.CredentialContext{Evidence: []authn.AuthenticationEvidence{{Method: method, Assurance: assurance, AuthenticatedAt: time.Now()}}}})
}
