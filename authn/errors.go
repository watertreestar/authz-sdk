package authn

import "errors"

var (
	ErrNoCredentials             = errors.New("no credentials")
	ErrInvalidCredentials        = errors.New("invalid credentials")
	ErrExpiredCredentials        = errors.New("expired credentials")
	ErrCredentialConflict        = errors.New("credential conflict")
	ErrAudienceMismatch          = errors.New("audience mismatch")
	ErrInsufficientAssurance     = errors.New("insufficient authentication assurance")
	ErrTenantBoundary            = errors.New("tenant boundary violation")
	ErrUnsupportedPrincipal      = errors.New("unsupported principal")
	ErrSessionNotFound           = errors.New("session not found")
	ErrAuthenticationUnavailable = errors.New("authentication service unavailable")
	ErrMethodDisabled            = errors.New("authentication method disabled")
	ErrIdleExpired               = errors.New("credential idle lifetime expired")
	ErrStaleAuthVersion          = errors.New("stale authentication version")
	ErrSessionLimitExceeded      = errors.New("active session limit exceeded")
)
