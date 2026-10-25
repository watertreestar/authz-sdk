package authn

import "authz-sdk/sdkerr"

var (
	ErrNoCredentials             = sdkerr.New(sdkerr.CodeAuthNoCredentials, sdkerr.ClassUnauthenticated, "no credentials")
	ErrInvalidCredentials        = sdkerr.New(sdkerr.CodeAuthInvalidCredentials, sdkerr.ClassUnauthenticated, "invalid credentials")
	ErrExpiredCredentials        = sdkerr.New(sdkerr.CodeAuthExpiredCredentials, sdkerr.ClassUnauthenticated, "expired credentials")
	ErrCredentialConflict        = sdkerr.New(sdkerr.CodeAuthCredentialConflict, sdkerr.ClassUnauthenticated, "credential conflict")
	ErrAudienceMismatch          = sdkerr.New(sdkerr.CodeAuthAudienceMismatch, sdkerr.ClassUnauthenticated, "audience mismatch")
	ErrInsufficientAssurance     = sdkerr.New(sdkerr.CodeAuthInsufficientAssurance, sdkerr.ClassUnauthenticated, "insufficient authentication assurance")
	ErrTenantBoundary            = sdkerr.New(sdkerr.CodeAuthTenantBoundary, sdkerr.ClassPermissionDenied, "tenant boundary violation")
	ErrUnsupportedPrincipal      = sdkerr.New(sdkerr.CodeAuthUnsupportedPrincipal, sdkerr.ClassInvalidArgument, "unsupported principal")
	ErrSessionNotFound           = sdkerr.New(sdkerr.CodeSessionNotFound, sdkerr.ClassNotFound, "session not found")
	ErrAuthenticationUnavailable = sdkerr.New(sdkerr.CodeAuthUnavailable, sdkerr.ClassUnavailable, "authentication service unavailable")
	ErrMethodDisabled            = sdkerr.New(sdkerr.CodeAuthMethodDisabled, sdkerr.ClassUnauthenticated, "authentication method disabled")
	ErrIdleExpired               = sdkerr.New(sdkerr.CodeSessionExpired, sdkerr.ClassUnauthenticated, "credential idle lifetime expired")
	ErrStaleAuthVersion          = sdkerr.New(sdkerr.CodeSessionRevoked, sdkerr.ClassUnauthenticated, "stale authentication version")
	ErrSessionLimitExceeded      = sdkerr.New(sdkerr.CodeSessionConflict, sdkerr.ClassFailedPrecondition, "active session limit exceeded")
)
