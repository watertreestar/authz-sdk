package authn

import (
	"time"
)

func authenticatedProof(principal Principal, method AuthMethod, assurance int) AuthResult {
	return AuthenticatedContext(SecurityContext{Principal: principal, Credential: CredentialContext{Evidence: []AuthenticationEvidence{{Method: method, Assurance: assurance, AuthenticatedAt: time.Now()}}}})
}
