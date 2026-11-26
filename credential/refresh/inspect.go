package refresh

import (
	"context"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

// InspectForClient verifies the COMPLETE secret digest without consuming it.
// Consumed tokens are returned for trusted reuse handling; never report these
// as active refresh tokens. A locator alone cannot cause family revocation.
// Returns isolated copies; callers cannot mutate stored ownership metadata.
func (m *Machine) InspectForClient(ctx context.Context, state State, raw, clientID string) (Family, Token, error) {
	id, tokenID, err := parse(raw)
	if err != nil {
		return Family{}, Token{}, err
	}
	index := familyIndex(state, id)
	if index < 0 {
		return Family{}, Token{}, ErrInvalidToken
	}
	f := state.Families[index]
	if clientID == "" || f.ClientID != clientID {
		return Family{}, Token{}, ErrInvalidToken
	}
	ti := tokenIndex(f, tokenID)
	if ti < 0 {
		return Family{}, Token{}, ErrInvalidToken
	}
	if err := m.verify(ctx, raw, f.Tokens[ti]); err != nil {
		return Family{}, Token{}, err
	}
	if f.LoginBinding != nil {
		b := f.LoginBinding
		if b.Validate() != nil || b.FamilyID != f.ID || b.ClientID != f.ClientID || b.TenantID != f.Subject.TenantID || b.SubjectID != f.Subject.ID {
			return Family{}, Token{}, loginstate.ErrBindingInvalid
		}
	}
	clone := State{Families: []Family{f}}.Clone().Families[0]
	return clone, clone.Tokens[ti], nil
}
