package loginstate

import "time"

// SessionRoot is the strict-mode metadata of a stable device login. It is not
// an opaque cookie session and is never rotated to extend login lifetime.
// The host associates it atomically with the existing session aggregate.
type SessionRoot struct {
	Binding           Binding   `json:"binding"`
	Version           uint64    `json:"version"`
	PlatformClass     string    `json:"platform_class"`
	CreatedAt         time.Time `json:"created_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
	AuthenticatedAt   time.Time `json:"authenticated_at"`
	ExpiresAt         time.Time `json:"expires_at"`
	AbsoluteExpiresAt time.Time `json:"absolute_expires_at"`
	Revoked           bool      `json:"revoked"`
	RememberMe        bool      `json:"remember_me,omitempty"`
}

// Validate checks structure, not current liveness. Revoked/expired records must
// remain readable for revocation, replay detection and audit.
func (s SessionRoot) Validate() error {
	if s.Binding.Validate() != nil || s.Version == 0 || !validID(s.PlatformClass) || s.CreatedAt.IsZero() || s.AuthenticatedAt.IsZero() || s.AuthenticatedAt.After(s.CreatedAt) || s.LastSeenAt.Before(s.CreatedAt) || !s.ExpiresAt.After(s.CreatedAt) || !s.AbsoluteExpiresAt.After(s.CreatedAt) || s.ExpiresAt.After(s.AbsoluteExpiresAt) {
		return ErrStateInvalid
	}
	return nil
}

// FamilyRoot is binding metadata, not a replacement for credential/refresh's
// token digests, consumption history or cryptographic verification.
type FamilyRoot struct {
	Binding   Binding   `json:"binding"`
	Version   uint64    `json:"version"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	Revoked   bool      `json:"revoked"`
}

func (f FamilyRoot) Validate() error {
	if f.Binding.Validate() != nil || f.Version == 0 || f.CreatedAt.IsZero() || !f.ExpiresAt.After(f.CreatedAt) {
		return ErrStateInvalid
	}
	return nil
}

func (s SessionRoot) MatchFamily(f FamilyRoot) error {
	if s.Validate() != nil || f.Validate() != nil {
		return ErrStateInvalid
	}
	if err := s.Binding.Match(f.Binding); err != nil {
		return err
	}
	if f.CreatedAt.Before(s.CreatedAt) || f.ExpiresAt.After(s.ExpiresAt) || f.ExpiresAt.After(s.AbsoluteExpiresAt) {
		return ErrStateInvalid
	}
	return nil
}

// ValidateSuccessor protects binding, original authentication, fixed deadlines
// and revocation monotonicity. It cannot be used to authorize mutations: command
// planners additionally constrain which fields may change for each operation.
func (s SessionRoot) ValidateSuccessor(next SessionRoot) error {
	if s.Validate() != nil || next.Validate() != nil {
		return ErrStateInvalid
	}
	if err := s.Binding.Match(next.Binding); err != nil {
		return err
	}
	if next.Version <= s.Version || next.RememberMe != s.RememberMe || next.PlatformClass != s.PlatformClass || !next.CreatedAt.Equal(s.CreatedAt) || !next.AuthenticatedAt.Equal(s.AuthenticatedAt) || !next.ExpiresAt.Equal(s.ExpiresAt) || !next.AbsoluteExpiresAt.Equal(s.AbsoluteExpiresAt) || next.LastSeenAt.Before(s.LastSeenAt) || (s.Revoked && !next.Revoked) {
		return ErrStateInvalid
	}
	return nil
}

func (f FamilyRoot) ValidateSuccessor(next FamilyRoot) error {
	if f.Validate() != nil || next.Validate() != nil {
		return ErrStateInvalid
	}
	if err := f.Binding.Match(next.Binding); err != nil {
		return err
	}
	if next.Version <= f.Version || !next.CreatedAt.Equal(f.CreatedAt) || !next.ExpiresAt.Equal(f.ExpiresAt) || (f.Revoked && !next.Revoked) {
		return ErrStateInvalid
	}
	return nil
}
