package authn

// AuthStatus distinguishes absence, successful authentication, and rejected credentials.
type AuthStatus uint8

const (
	AuthNotApplicable AuthStatus = iota
	AuthAuthenticated
	AuthRejected
)

// Credential is a credential extracted from a request.
type Credential struct {
	Kind       string
	Value      string
	Attributes map[string]string
}

// AuthRequest is transport-neutral authentication input.
type AuthRequest struct {
	Credentials       []Credential
	ExpectedAudience  string
	TenantID          string
	RequiredAssurance int
	Attributes        map[string]any
}

// AuthResult is returned by an Authenticator or AuthManager.
type AuthResult struct {
	Status    AuthStatus
	Principal Principal
	Method    AuthMethod
	Assurance int
	Err       error
}

func NotApplicable() AuthResult {
	return AuthResult{Status: AuthNotApplicable}
}

func Authenticated(principal Principal, method AuthMethod, assurance int) AuthResult {
	principal.Methods = appendMethod(principal.Methods, method)
	if assurance > principal.Assurance {
		principal.Assurance = assurance
	}
	return AuthResult{
		Status:    AuthAuthenticated,
		Principal: principal,
		Method:    method,
		Assurance: assurance,
	}
}

func Rejected(err error) AuthResult {
	return AuthResult{Status: AuthRejected, Err: err}
}

func appendMethod(methods []AuthMethod, method AuthMethod) []AuthMethod {
	if method == "" {
		return methods
	}
	for _, existing := range methods {
		if existing == method {
			return methods
		}
	}
	return append(methods, method)
}
