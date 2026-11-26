// Package sdkerr defines stable, transport-neutral SDK error contracts.
package sdkerr

import "errors"

type Code string

type Class string

const (
	ClassInvalidArgument    Class = "invalid_argument"
	ClassUnauthenticated    Class = "unauthenticated"
	ClassPermissionDenied   Class = "permission_denied"
	ClassNotFound           Class = "not_found"
	ClassConflict           Class = "conflict"
	ClassFailedPrecondition Class = "failed_precondition"
	ClassUnavailable        Class = "unavailable"
	ClassInternal           Class = "internal"
)

const (
	CodeUnknown                    Code = "sdk.unknown"
	CodeInvalidConfiguration       Code = "sdk.invalid_configuration"
	CodeInvalidArgument            Code = "sdk.invalid_argument"
	CodeReplayInvalid              Code = "security.replay_invalid"
	CodeReplayUnavailable          Code = "security.replay_unavailable"
	CodeSnapshotInvalid            Code = "snapshot.invalid"
	CodeSnapshotVersionUnsupported Code = "snapshot.version_unsupported"
	CodeSnapshotMigrationFailed    Code = "snapshot.migration_failed"
	CodeAuditEventInvalid          Code = "audit.event_invalid"
	CodeAuditSchemaUnsupported     Code = "audit.schema_unsupported"
	CodeTransitionInvalid          Code = "transition.invalid"
	CodeEffectInvalid              Code = "effect.invalid"
	CodeEffectProofInvalid         Code = "effect.proof_invalid"
	CodeAttemptInvalid             Code = "risk.attempt_invalid"
	CodeAttemptGuardUnavailable    Code = "risk.attempt_guard_unavailable"
	CodeRequestMetadataInvalid     Code = "http.request_metadata_invalid"
	CodeOAuthHTTPInvalid           Code = "oauth.http_invalid"
	CodeChallengeInvalid           Code = "security.challenge_invalid"
	CodeChallengeReplay            Code = "security.challenge_replay"
	CodeChallengeUnavailable       Code = "security.challenge_unavailable"

	CodeAuthNoCredentials        Code = "auth.no_credentials"
	CodeAuthInvalidCredentials   Code = "auth.invalid_credentials"
	CodeAuthExpiredCredentials   Code = "auth.expired_credentials"
	CodeAuthCredentialConflict   Code = "auth.credential_conflict"
	CodeAuthAudienceMismatch     Code = "auth.audience_mismatch"
	CodeAuthTenantBoundary       Code = "auth.tenant_boundary"
	CodeAuthUnsupportedPrincipal Code = "auth.unsupported_principal"
	CodeAuthUnavailable          Code = "auth.unavailable"
	CodeAuthMethodDisabled       Code = "auth.method_disabled"
	CodeAuthStepUpRequired       Code = "auth.step_up_required"
	CodeAuthInvalidPolicy        Code = "auth.invalid_policy"
	CodeAuthPolicyNotFound       Code = "auth.policy_not_found"
	CodeAuthCSRFRejected         Code = "auth.csrf_rejected"
	CodeAuthCSRFUnavailable      Code = "auth.csrf_unavailable"
	CodeAuthCookieInvalid        Code = "auth.cookie_invalid"
	CodeAuthRememberMeDisabled   Code = "auth.remember_me_disabled"
	CodeSafeInvalid              Code = "safe.invalid"
	CodeSafeRequired             Code = "safe.required"
	CodeSafeProofInvalid         Code = "safe.proof_invalid"
	CodeSafeProofReplay          Code = "safe.proof_replay"
	CodeSafeDisabled             Code = "safe.disabled"
	CodeSafeUnavailable          Code = "safe.unavailable"

	CodeAuthAccountSystemMismatch Code = "auth.account_system_mismatch"
	CodeAccountSystemNotFound     Code = "account_system.not_found"

	CodeIdentityInvalid         Code = "identity.invalid"
	CodeIdentityAccountNotFound Code = "identity.account_not_found"
	CodeIdentityBindingNotFound Code = "identity.binding_not_found"
	CodeIdentityConflict        Code = "identity.conflict"
	CodeIdentityDisabled        Code = "identity.disabled"

	CodeSessionInvalid  Code = "session.invalid"
	CodeSessionNotFound Code = "session.not_found"
	CodeSessionConflict Code = "session.conflict"
	CodeSessionExpired  Code = "session.expired"
	CodeSessionRevoked  Code = "session.revoked"

	CodeLoginBindingInvalid         Code = "login.binding_invalid"
	CodeLoginStateInvalid           Code = "login.state_invalid"
	CodeLoginSessionInactive        Code = "login.session_inactive"
	CodeLoginVersionStale           Code = "login.version_stale"
	CodeLoginAdmissionDenied        Code = "login.admission_denied"
	CodeLoginCommitConflict         Code = "login.commit_conflict"
	CodeLoginUnavailable            Code = "login.unavailable"
	CodeLoginCommitUnknown          Code = "login.commit_unknown"
	CodeLoginReauthenticationNeeded Code = "login.reauthentication_required"

	CodeDelegationInvalid        Code = "delegation.invalid"
	CodeDelegationNotFound       Code = "delegation.not_found"
	CodeDelegationExpired        Code = "delegation.expired"
	CodeDelegationDenied         Code = "delegation.denied"
	CodeDelegationScopeExceeded  Code = "delegation.scope_exceeded"
	CodeDelegationResourceDenied Code = "delegation.resource_denied"

	CodeAuthorizationDenied           Code = "authorization.denied"
	CodeRestrictionInvalid            Code = "restriction.invalid"
	CodeRestrictionDenied             Code = "restriction.denied"
	CodeRestrictionUnavailable        Code = "restriction.unavailable"
	CodeConstraintInvalid             Code = "authorization.constraint_invalid"
	CodeConstraintConflict            Code = "authorization.constraint_conflict"
	CodeConstraintEnforcementRequired Code = "authorization.constraint_enforcement_required"

	CodeCredentialInvalid     Code = "credential.invalid"
	CodeCredentialNotFound    Code = "credential.not_found"
	CodeCredentialConflict    Code = "credential.conflict"
	CodeCredentialUnavailable Code = "credential.unavailable"
	CodeTokenInvalid          Code = "token.invalid"
	CodeTokenExpired          Code = "token.expired"
	CodeTokenUnavailable      Code = "token.unavailable"
	CodeStateInvalid          Code = "state.invalid"
	CodeStateNotFound         Code = "state.not_found"
	CodeStateConflict         Code = "state.conflict"

	CodeFederationInvalid        Code = "federation.invalid"
	CodeFederationNotFound       Code = "federation.not_found"
	CodeFederationConflict       Code = "federation.conflict"
	CodeProvisioningDenied       Code = "provisioning.denied"
	CodeProvisioningExpired      Code = "provisioning.expired"
	CodeMFAInvalid               Code = "mfa.invalid"
	CodeMFAReplay                Code = "mfa.replay"
	CodeMFAProofRequired         Code = "mfa.proof_required"
	CodeRecoveryInvalid          Code = "recovery.invalid"
	CodeRecoveryProofRequired    Code = "recovery.proof_required"
	CodeOAuthInvalid             Code = "oauth.invalid"
	CodeOAuthClientInvalid       Code = "oauth.client_invalid"
	CodeOAuthConsentRequired     Code = "oauth.consent_required"
	CodeOAuthCodeReplay          Code = "oauth.code_replay"
	CodeFederationLinkInvalid    Code = "federation.link_invalid"
	CodeResourceSelectorInvalid  Code = "resource.selector_invalid"
	CodeResourceSelectorConflict Code = "resource.selector_conflict"
	CodeComplianceInvalid        Code = "compliance.invalid"
	CodeLogoutInvalid            Code = "logout.invalid"
	CodeClientAssertionInvalid   Code = "client_assertion.invalid"
	CodeClientAssertionReplay    Code = "client_assertion.replay"
	CodeAppGrantInvalid          Code = "app_grant.invalid"
	CodeAppGrantDenied           Code = "app_grant.denied"
	CodeRelationshipInvalid      Code = "relationship.invalid"
	CodeRelationshipUnavailable  Code = "relationship.unavailable"
	CodeRiskInvalid              Code = "risk.invalid"
	CodeRotationInvalid          Code = "rotation.invalid"
)

var (
	ErrInvalidConfiguration = New(CodeInvalidConfiguration, ClassInvalidArgument, "invalid sdk configuration")
	ErrInvalidArgument      = New(CodeInvalidArgument, ClassInvalidArgument, "invalid sdk argument")
)

type Error struct {
	code    Code
	class   Class
	message string
}

func New(code Code, class Class, message string) *Error {
	if code == "" {
		code = CodeUnknown
	}
	if class == "" {
		class = ClassInternal
	}
	return &Error{code: code, class: class, message: message}
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.message
}

func (e *Error) SDKErrorCode() Code {
	if e == nil {
		return CodeUnknown
	}
	return e.code
}

func (e *Error) SDKErrorClass() Class {
	if e == nil {
		return ClassInternal
	}
	return e.class
}

type coded interface{ SDKErrorCode() Code }
type classified interface{ SDKErrorClass() Class }

func CodeOf(err error) Code {
	var value coded
	if errors.As(err, &value) {
		return value.SDKErrorCode()
	}
	return CodeUnknown
}

func ClassOf(err error) Class {
	var value classified
	if errors.As(err, &value) {
		return value.SDKErrorClass()
	}
	return ClassInternal
}
