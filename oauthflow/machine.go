package oauthflow

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"net"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/sdkerr"
)

var (
	ErrInvalid         = sdkerr.New(sdkerr.CodeOAuthInvalid, sdkerr.ClassInvalidArgument, "invalid oauth operation")
	ErrClientInvalid   = sdkerr.New(sdkerr.CodeOAuthClientInvalid, sdkerr.ClassFailedPrecondition, "oauth client is invalid or inactive")
	ErrConsentRequired = sdkerr.New(sdkerr.CodeOAuthConsentRequired, sdkerr.ClassPermissionDenied, "approved consent is required")
	ErrCodeReplay      = sdkerr.New(sdkerr.CodeOAuthCodeReplay, sdkerr.ClassConflict, "authorization code was already used")
	ErrNotFound        = sdkerr.New(sdkerr.CodeOAuthInvalid, sdkerr.ClassNotFound, "oauth aggregate not found")
	ErrVersionConflict = sdkerr.New(sdkerr.CodeStateConflict, sdkerr.ClassConflict, "oauth state version conflict")
)

type Machine struct{ now func() time.Time }
type Option func(*Machine)

func WithClock(clock func() time.Time) Option {
	return func(machine *Machine) {
		if clock != nil {
			machine.now = clock
		}
	}
}

func NewMachine(options ...Option) *Machine {
	machine := &Machine{now: time.Now}
	for _, option := range options {
		if option != nil {
			option(machine)
		}
	}
	return machine
}

func (m *Machine) RegisterClient(state State, client ClientDefinition, actor string) (State, []audit.Event, error) {
	client = normalizeClient(client)
	if clientIndex(state, client.ID) >= 0 || validateClient(client) != nil {
		return state, []audit.Event{m.denied("oauth.client_register", client.TenantID, client.ID, actor, ErrClientInvalid)}, ErrClientInvalid
	}
	now := m.now()
	client.Status = ClientRegistered
	client.Version = 1
	client.CreatedAt = now
	client.UpdatedAt = now
	next := state.Clone()
	next.Version++
	next.Clients = append(next.Clients, client)
	return next, []audit.Event{m.event("oauth.client_registered", client.TenantID, client.ID, actor, next.Version)}, nil
}

func (m *Machine) ActivateClient(state State, id, actor string) (State, []audit.Event, error) {
	return m.setClientStatus(state, id, actor, ClientActive, "oauth.client_activated", ClientRegistered, ClientSuspended)
}

func (m *Machine) SuspendClient(state State, id, actor string) (State, []audit.Event, error) {
	return m.setClientStatus(state, id, actor, ClientSuspended, "oauth.client_suspended", ClientActive)
}

func (m *Machine) RevokeClient(state State, id, actor string) (State, []audit.Event, error) {
	i := clientIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Clients[i].Status == ClientRevoked {
		return state, []audit.Event{m.denied("oauth.client_revoke", state.Clients[i].TenantID, id, actor, ErrClientInvalid)}, ErrClientInvalid
	}
	return m.updateClientStatus(state, i, ClientRevoked, "oauth.client_revoked", actor)
}

func (m *Machine) ValidateAuthorizationRequest(state State, request AuthorizationRequest) (ClientDefinition, error) {
	request = normalizeAuthorizationRequest(request)
	if err := ValidateInteractionRequest(request); err != nil {
		return ClientDefinition{}, err
	}
	i := clientIndex(state, request.ClientID)
	if i < 0 {
		return ClientDefinition{}, ErrClientInvalid
	}
	client := state.Clients[i]
	if client.Status != ClientActive || client.TenantID != request.TenantID || request.ResponseType != "code" || request.State == "" || len(request.Scopes) == 0 || len(request.Audiences) == 0 || !containsString(client.RedirectURIs, request.RedirectURI) || !subsetStrings(request.Scopes, client.AllowedScopes) || !subsetStrings(request.Audiences, client.AllowedAudiences) || !containsGrant(client.GrantTypes, GrantAuthorizationCode) {
		return ClientDefinition{}, ErrInvalid
	}
	if containsString(request.Scopes, "openid") && request.Nonce == "" {
		return ClientDefinition{}, ErrInvalid
	}
	pkceRequired := client.Type == ClientPublic || client.PKCEPolicy == PKCERequired
	if request.CodeChallengeMethod != "" && request.CodeChallengeMethod != PKCEMethodS256 {
		return ClientDefinition{}, ErrInvalid
	}
	if pkceRequired && (request.CodeChallengeMethod != PKCEMethodS256 || !validPKCEValue(request.CodeChallenge)) {
		return ClientDefinition{}, ErrInvalid
	}
	if request.CodeChallengeMethod == PKCEMethodS256 && !validPKCEValue(request.CodeChallenge) {
		return ClientDefinition{}, ErrInvalid
	}
	return client, nil
}

func (m *Machine) RequestConsent(state State, consent Consent, request AuthorizationRequest, actor string) (State, []audit.Event, error) {
	request = normalizeAuthorizationRequest(request)
	if _, err := m.ValidateAuthorizationRequest(state, request); err != nil {
		return state, []audit.Event{m.denied("oauth.consent_request", request.TenantID, consent.ID, actor, err)}, err
	}
	consent.ID, consent.SubjectID = trim(consent.ID), trim(consent.SubjectID)
	if consent.ID == "" || consent.SubjectID == "" || consentIndex(state, consent.ID) >= 0 || !m.now().Before(consent.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	now := m.now()
	consent.TenantID = request.TenantID
	consent.ClientID = request.ClientID
	consent.RequestedScopes = request.Scopes
	consent.RequestedAudiences = request.Audiences
	consent.GrantedScopes = nil
	consent.GrantedAudiences = nil
	consent.Status = ConsentRequested
	consent.Version = 1
	consent.CreatedAt = now
	consent.UpdatedAt = now
	next := state.Clone()
	next.Version++
	next.Consents = append(next.Consents, consent)
	return next, []audit.Event{m.event("oauth.consent_requested", consent.TenantID, consent.ID, actor, next.Version)}, nil
}

func (m *Machine) ApproveConsent(state State, id string, scopes, audiences []string, actor string) (State, []audit.Event, error) {
	i := consentIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	consent := state.Consents[i]
	scopes, audiences = uniqueSorted(scopes), uniqueSorted(audiences)
	if consent.Status != ConsentRequested || !m.now().Before(consent.ExpiresAt) || len(scopes) == 0 || len(audiences) == 0 || !subsetStrings(scopes, consent.RequestedScopes) || !subsetStrings(audiences, consent.RequestedAudiences) {
		return state, []audit.Event{m.denied("oauth.consent_approve", consent.TenantID, id, actor, ErrInvalid)}, ErrInvalid
	}
	next := state.Clone()
	next.Version++
	next.Consents[i].Status = ConsentApproved
	next.Consents[i].GrantedScopes = scopes
	next.Consents[i].GrantedAudiences = audiences
	next.Consents[i].UpdatedAt = m.now()
	next.Consents[i].Version++
	return next, []audit.Event{m.event("oauth.consent_approved", consent.TenantID, id, actor, next.Version)}, nil
}

func (m *Machine) DenyConsent(state State, id, actor string) (State, []audit.Event, error) {
	return m.setConsentStatus(state, id, actor, ConsentDenied, "oauth.consent_denied", ConsentRequested)
}

func (m *Machine) RevokeConsent(state State, id, actor string) (State, []audit.Event, error) {
	return m.setConsentStatus(state, id, actor, ConsentRevoked, "oauth.consent_revoked", ConsentApproved)
}

func (m *Machine) ExpireConsent(state State, id, actor string) (State, []audit.Event, error) {
	i := consentIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	consent := state.Consents[i]
	if (consent.Status != ConsentRequested && consent.Status != ConsentApproved) || m.now().Before(consent.ExpiresAt) {
		return state, nil, ErrInvalid
	}
	return m.updateConsentStatus(state, i, ConsentExpired, "oauth.consent_expired", actor)
}

func (m *Machine) IssueAuthorizationCode(state State, plaintextCode string, issue CodeIssueRequest, actor string) (State, []audit.Event, error) {
	request := normalizeAuthorizationRequest(issue.Authorization)
	if _, err := m.ValidateAuthorizationRequest(state, request); err != nil {
		return state, []audit.Event{m.denied("oauth.code_issue", request.TenantID, issue.ID, actor, err)}, err
	}
	ci := consentIndex(state, issue.ConsentID)
	issue.ID, issue.SubjectID, plaintextCode = trim(issue.ID), trim(issue.SubjectID), strings.TrimSpace(plaintextCode)
	issue.Authentication = normalizeSubjectAuthenticationEvidence(issue.Authentication)
	if ci < 0 || issue.ID == "" || issue.SubjectID == "" || len(plaintextCode) < 32 || codeIndex(state, issue.ID) >= 0 || !m.now().Before(issue.ExpiresAt) ||
		!validSubjectAuthenticationEvidence(issue.Authentication, request.TenantID, issue.SubjectID, m.now()) {
		return state, nil, ErrInvalid
	}
	consent := state.Consents[ci]
	if consent.Status != ConsentApproved || !m.now().Before(consent.ExpiresAt) || issue.ExpiresAt.After(consent.ExpiresAt) || consent.TenantID != request.TenantID || consent.ClientID != request.ClientID || consent.SubjectID != issue.SubjectID || !subsetStrings(request.Scopes, consent.GrantedScopes) || !subsetStrings(request.Audiences, consent.GrantedAudiences) {
		return state, []audit.Event{m.denied("oauth.code_issue", request.TenantID, issue.ID, actor, ErrConsentRequired)}, ErrConsentRequired
	}
	decision, err := DecideInteraction(request, InteractionEvidence{Authentication: issue.Authentication, ConsentApprovedAt: consent.UpdatedAt, AccountSelectedAt: issue.AccountSelectedAt}, m.now())
	if err != nil || decision.Action != "continue" {
		return state, nil, ErrInvalid
	}
	now := m.now()
	code := AuthorizationCode{AuthenticationVersion: issue.Authentication.AuthenticationVersion, ID: issue.ID, TenantID: request.TenantID, ClientID: request.ClientID, SubjectID: issue.SubjectID, ConsentID: consent.ID, RedirectURI: request.RedirectURI, Scopes: request.Scopes, Audiences: request.Audiences, CodeDigest: digest(plaintextCode), CodeChallenge: request.CodeChallenge, CodeChallengeMethod: request.CodeChallengeMethod, Nonce: request.Nonce, AuthenticatedAt: issue.Authentication.AuthenticatedAt, AuthenticationMethods: issue.Authentication.Methods, AuthenticationAssurance: issue.Authentication.Assurance, Status: CodeIssued, ExpiresAt: issue.ExpiresAt, CreatedAt: now, UpdatedAt: now, Version: 1}
	next := state.Clone()
	next.Version++
	next.Codes = append(next.Codes, code)
	return next, []audit.Event{m.event("oauth.authorization_code_issued", code.TenantID, code.ID, actor, next.Version)}, nil
}

func (m *Machine) ExchangeAuthorizationCode(state State, request CodeExchangeRequest, actor string) (State, TokenIssueIntent, []audit.Event, error) {
	return m.exchangeAuthorizationCode(state, request, nil, actor)
}

// ExchangeAuthorizationCodeWithVerifier verifies a confidential client's
// presented credential before consuming the authorization code. Public clients
// should continue using ExchangeAuthorizationCode with PKCE and method "none".
func (m *Machine) ExchangeAuthorizationCodeWithVerifier(ctx context.Context, state State, request CodeExchangeRequest, input ClientAuthenticationInput, verifier ClientAuthenticationVerifier, actor string) (State, TokenIssueIntent, []audit.Event, error) {
	request.TenantID, request.ClientID, request.RedirectURI = trim(request.TenantID), trim(request.ClientID), trim(request.RedirectURI)
	clientPosition := clientIndex(state, request.ClientID)
	if clientPosition < 0 || verifier == nil {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrClientInvalid)}, ErrClientInvalid
	}
	client := state.Clients[clientPosition]
	if client.Type != ClientConfidential || client.Status != ClientActive || client.TenantID != request.TenantID {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrClientInvalid)}, ErrClientInvalid
	}
	input.Method = ClientAuthenticationMethod(trim(string(input.Method)))
	if !slices.Contains(client.AuthenticationMethods, input.Method) || input.Method == AuthMethodNone {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrClientInvalid)}, ErrClientInvalid
	}
	evidence, err := verifier.VerifyClientAuthentication(ctx, client, input)
	if err != nil || !validClientAuthenticationEvidence(client, input, evidence, m.now()) {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrClientInvalid)}, ErrClientInvalid
	}
	request.AuthenticationMethod = evidence.Method
	return m.exchangeAuthorizationCode(state, request, &evidence, actor)
}

func (m *Machine) exchangeAuthorizationCode(state State, request CodeExchangeRequest, evidence *ClientAuthenticationEvidence, actor string) (State, TokenIssueIntent, []audit.Event, error) {
	request.TenantID, request.ClientID, request.RedirectURI = trim(request.TenantID), trim(request.ClientID), trim(request.RedirectURI)
	if request.ExpectedStateVersion != state.Version {
		return state, TokenIssueIntent{}, nil, ErrVersionConflict
	}
	clientPosition := clientIndex(state, request.ClientID)
	if clientPosition < 0 {
		return state, TokenIssueIntent{}, nil, ErrClientInvalid
	}
	client := state.Clients[clientPosition]
	if client.Status != ClientActive || client.TenantID != request.TenantID || !validExchangeAuthentication(client, request.AuthenticationMethod, evidence) {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrClientInvalid)}, ErrClientInvalid
	}
	digestValue := digest(strings.TrimSpace(request.Code))
	i := codeDigestIndex(state, digestValue)
	if i < 0 {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", request.TenantID, "", actor, ErrInvalid)}, ErrInvalid
	}
	code := state.Codes[i]
	if code.Status == CodeConsumed {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", code.TenantID, code.ID, actor, ErrCodeReplay)}, ErrCodeReplay
	}
	if code.Status != CodeIssued || !m.now().Before(code.ExpiresAt) || code.TenantID != request.TenantID || code.ClientID != request.ClientID || code.RedirectURI != request.RedirectURI || !verifyPKCE(code, request.CodeVerifier) {
		return state, TokenIssueIntent{}, []audit.Event{m.denied("oauth.code_exchange", code.TenantID, code.ID, actor, ErrInvalid)}, ErrInvalid
	}
	consentPosition := consentIndex(state, code.ConsentID)
	if consentPosition < 0 {
		return state, TokenIssueIntent{}, nil, ErrConsentRequired
	}
	consent := state.Consents[consentPosition]
	if consent.Status != ConsentApproved || !m.now().Before(consent.ExpiresAt) || consent.TenantID != code.TenantID || consent.ClientID != code.ClientID || consent.SubjectID != code.SubjectID || !subsetStrings(code.Scopes, consent.GrantedScopes) || !subsetStrings(code.Audiences, consent.GrantedAudiences) {
		return state, TokenIssueIntent{}, nil, ErrConsentRequired
	}
	next := state.Clone()
	next.Version++
	next.Codes[i].Status = CodeConsumed
	next.Codes[i].UpdatedAt = m.now()
	next.Codes[i].Version++
	intent := TokenIssueIntent{TenantID: code.TenantID, ClientID: code.ClientID, SubjectID: code.SubjectID, ConsentID: code.ConsentID, AuthorizationID: code.ID, Scopes: append([]string(nil), code.Scopes...), Audiences: append([]string(nil), code.Audiences...), Nonce: code.Nonce, AuthenticatedAt: code.AuthenticatedAt, AuthenticationMethods: append([]string(nil), code.AuthenticationMethods...), AuthenticationAssurance: code.AuthenticationAssurance}
	return next, intent, []audit.Event{m.event("oauth.authorization_code_consumed", code.TenantID, code.ID, actor, next.Version)}, nil
}

func (m *Machine) RevokeAuthorizationCode(state State, id, actor string) (State, []audit.Event, error) {
	return m.setCodeStatus(state, id, actor, CodeRevoked, "oauth.authorization_code_revoked")
}

func (m *Machine) ExpireAuthorizationCode(state State, id, actor string) (State, []audit.Event, error) {
	i := codeIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Codes[i].Status != CodeIssued || m.now().Before(state.Codes[i].ExpiresAt) {
		return state, nil, ErrInvalid
	}
	return m.updateCodeStatus(state, i, CodeExpired, "oauth.authorization_code_expired", actor)
}

func (m *Machine) setClientStatus(state State, id, actor string, to ClientStatus, action string, from ...ClientStatus) (State, []audit.Event, error) {
	i := clientIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if !slices.Contains(from, state.Clients[i].Status) {
		return state, []audit.Event{m.denied(action, state.Clients[i].TenantID, id, actor, ErrClientInvalid)}, ErrClientInvalid
	}
	return m.updateClientStatus(state, i, to, action, actor)
}

func (m *Machine) updateClientStatus(state State, i int, status ClientStatus, action, actor string) (State, []audit.Event, error) {
	next := state.Clone()
	next.Version++
	next.Clients[i].Status = status
	next.Clients[i].UpdatedAt = m.now()
	next.Clients[i].Version++
	return next, []audit.Event{m.event(action, next.Clients[i].TenantID, next.Clients[i].ID, actor, next.Version)}, nil
}

func (m *Machine) setConsentStatus(state State, id, actor string, to ConsentStatus, action string, from ...ConsentStatus) (State, []audit.Event, error) {
	i := consentIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if !slices.Contains(from, state.Consents[i].Status) {
		return state, nil, ErrInvalid
	}
	return m.updateConsentStatus(state, i, to, action, actor)
}

func (m *Machine) updateConsentStatus(state State, i int, status ConsentStatus, action, actor string) (State, []audit.Event, error) {
	next := state.Clone()
	next.Version++
	next.Consents[i].Status = status
	next.Consents[i].UpdatedAt = m.now()
	next.Consents[i].Version++
	return next, []audit.Event{m.event(action, next.Consents[i].TenantID, next.Consents[i].ID, actor, next.Version)}, nil
}

func (m *Machine) setCodeStatus(state State, id, actor string, status AuthorizationCodeStatus, action string) (State, []audit.Event, error) {
	i := codeIndex(state, id)
	if i < 0 {
		return state, nil, ErrNotFound
	}
	if state.Codes[i].Status != CodeIssued {
		return state, nil, ErrInvalid
	}
	return m.updateCodeStatus(state, i, status, action, actor)
}

func (m *Machine) updateCodeStatus(state State, i int, status AuthorizationCodeStatus, action, actor string) (State, []audit.Event, error) {
	next := state.Clone()
	next.Version++
	next.Codes[i].Status = status
	next.Codes[i].UpdatedAt = m.now()
	next.Codes[i].Version++
	return next, []audit.Event{m.event(action, next.Codes[i].TenantID, next.Codes[i].ID, actor, next.Version)}, nil
}

func (m *Machine) event(action, tenantID, resourceID, actor string, version uint64) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: action, Outcome: audit.OutcomeSuccess, TenantID: tenantID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, Resource: audit.Resource{Type: "oauth", ID: resourceID, TenantID: tenantID}, StateVersion: version, At: m.now()}
}

func (m *Machine) denied(action, tenantID, resourceID, actor string, err error) audit.Event {
	return audit.Event{SchemaVersion: audit.SchemaVersion, Category: audit.CategoryAuthorization, Action: action, Outcome: audit.OutcomeDenied, Code: sdkerr.CodeOf(err), TenantID: tenantID, Actor: audit.Identity{ID: actor, TenantID: tenantID}, Resource: audit.Resource{Type: "oauth", ID: resourceID, TenantID: tenantID}, At: m.now()}
}

func normalizeClient(client ClientDefinition) ClientDefinition {
	client.ID, client.TenantID, client.AppID, client.Name = trim(client.ID), trim(client.TenantID), trim(client.AppID), trim(client.Name)
	client.RedirectURIs = uniqueSorted(client.RedirectURIs)
	client.AllowedScopes = uniqueSorted(client.AllowedScopes)
	client.AllowedAudiences = uniqueSorted(client.AllowedAudiences)
	client.GrantTypes = unique(client.GrantTypes)
	client.AuthenticationMethods = unique(client.AuthenticationMethods)
	return client
}

func validateClient(client ClientDefinition) error {
	if client.ID == "" || client.TenantID == "" || client.Name == "" || (client.Type != ClientPublic && client.Type != ClientConfidential) || len(client.GrantTypes) == 0 || len(client.AllowedScopes) == 0 || len(client.AllowedAudiences) == 0 {
		return ErrClientInvalid
	}
	for _, grant := range client.GrantTypes {
		if grant != GrantAuthorizationCode && grant != GrantClientCredentials && grant != GrantRefreshToken {
			return ErrClientInvalid
		}
	}
	if containsGrant(client.GrantTypes, GrantAuthorizationCode) {
		if len(client.RedirectURIs) == 0 {
			return ErrClientInvalid
		}
		for _, redirectURI := range client.RedirectURIs {
			if !validRedirectURI(redirectURI) {
				return ErrClientInvalid
			}
		}
	}
	if client.Type == ClientPublic {
		if len(client.AuthenticationMethods) != 1 || client.AuthenticationMethods[0] != AuthMethodNone || client.PKCEPolicy != PKCERequired || containsGrant(client.GrantTypes, GrantClientCredentials) {
			return ErrClientInvalid
		}
		return nil
	}
	if len(client.AuthenticationMethods) == 0 || slices.Contains(client.AuthenticationMethods, AuthMethodNone) {
		return ErrClientInvalid
	}
	for _, method := range client.AuthenticationMethods {
		if method != AuthMethodClientSecretBasic && method != AuthMethodPrivateKeyJWT && method != AuthMethodMTLS {
			return ErrClientInvalid
		}
	}
	return nil
}

func validRedirectURI(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme == "" || parsed.Fragment != "" || parsed.User != nil {
		return false
	}
	if parsed.Scheme == "https" {
		return parsed.Host != ""
	}
	if parsed.Scheme == "http" {
		host := parsed.Hostname()
		return host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
	}
	return parsed.Host != "" || parsed.Opaque != "" || parsed.Path != ""
}

func normalizeAuthorizationRequest(request AuthorizationRequest) AuthorizationRequest {
	request.TenantID, request.ClientID, request.RedirectURI, request.ResponseType = trim(request.TenantID), trim(request.ClientID), trim(request.RedirectURI), trim(request.ResponseType)
	request.CodeChallenge, request.CodeChallengeMethod = trim(request.CodeChallenge), trim(request.CodeChallengeMethod)
	request.Scopes = uniqueSorted(request.Scopes)
	request.Audiences = uniqueSorted(request.Audiences)
	return request
}

func validExchangeAuthentication(client ClientDefinition, method ClientAuthenticationMethod, evidence *ClientAuthenticationEvidence) bool {
	if client.Type == ClientPublic {
		return method == AuthMethodNone && evidence == nil
	}
	return evidence != nil && evidence.ClientID == client.ID && evidence.Method == method && slices.Contains(client.AuthenticationMethods, method)
}

func validClientAuthenticationEvidence(client ClientDefinition, input ClientAuthenticationInput, evidence ClientAuthenticationEvidence, now time.Time) bool {
	if evidence.ClientID != client.ID || evidence.Method != input.Method || trim(evidence.VerificationID) == "" || evidence.VerifiedAt.IsZero() {
		return false
	}
	verifiedAt := evidence.VerifiedAt.UTC()
	now = now.UTC()
	return !verifiedAt.After(now) && now.Sub(verifiedAt) <= 5*time.Minute
}

func normalizeSubjectAuthenticationEvidence(evidence SubjectAuthenticationEvidence) SubjectAuthenticationEvidence {
	evidence.TenantID = trim(evidence.TenantID)
	evidence.SubjectID = trim(evidence.SubjectID)
	evidence.Methods = uniqueSorted(evidence.Methods)
	evidence.AuthenticatedAt = evidence.AuthenticatedAt.UTC()
	return evidence
}

func validSubjectAuthenticationEvidence(evidence SubjectAuthenticationEvidence, tenantID, subjectID string, now time.Time) bool {
	return evidence.TenantID == tenantID && evidence.SubjectID == subjectID && !evidence.AuthenticatedAt.IsZero() &&
		!evidence.AuthenticatedAt.After(now.UTC()) && len(evidence.Methods) > 0 && evidence.Assurance > 0
}

func verifyPKCE(code AuthorizationCode, verifier string) bool {
	if code.CodeChallenge == "" && code.CodeChallengeMethod == "" {
		return true
	}
	if code.CodeChallengeMethod != PKCEMethodS256 || !validPKCEValue(verifier) {
		return false
	}
	sum := sha256.Sum256([]byte(verifier))
	actual := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(actual), []byte(code.CodeChallenge)) == 1
}

func validPKCEValue(value string) bool {
	if len(value) < 43 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !(character >= 'A' && character <= 'Z') && !(character >= 'a' && character <= 'z') && !(character >= '0' && character <= '9') && character != '-' && character != '.' && character != '_' && character != '~' {
			return false
		}
	}
	return true
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func clientIndex(state State, id string) int {
	for i := range state.Clients {
		if state.Clients[i].ID == trim(id) {
			return i
		}
	}
	return -1
}

func consentIndex(state State, id string) int {
	for i := range state.Consents {
		if state.Consents[i].ID == trim(id) {
			return i
		}
	}
	return -1
}

func codeIndex(state State, id string) int {
	for i := range state.Codes {
		if state.Codes[i].ID == trim(id) {
			return i
		}
	}
	return -1
}

func codeDigestIndex(state State, target string) int {
	for i := range state.Codes {
		if subtle.ConstantTimeCompare([]byte(state.Codes[i].CodeDigest), []byte(target)) == 1 {
			return i
		}
	}
	return -1
}

func subsetStrings(values, allowed []string) bool {
	for _, value := range values {
		if !containsString(allowed, value) {
			return false
		}
	}
	return true
}

func containsString(values []string, target string) bool      { return slices.Contains(values, target) }
func containsGrant(values []GrantType, target GrantType) bool { return slices.Contains(values, target) }
func trim(value string) string                                { return strings.TrimSpace(value) }

func uniqueSorted(values []string) []string {
	result := make([]string, 0, len(values))
	for _, value := range values {
		value = trim(value)
		if value != "" && !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	sort.Strings(result)
	return result
}

func unique[T comparable](values []T) []T {
	result := make([]T, 0, len(values))
	for _, value := range values {
		if !slices.Contains(result, value) {
			result = append(result, value)
		}
	}
	return result
}
