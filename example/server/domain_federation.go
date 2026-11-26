package server

import (
	"github.com/watertreestar/authz-sdk/challenge"
	"github.com/watertreestar/authz-sdk/federation"
	"github.com/watertreestar/authz-sdk/jose"
	"github.com/watertreestar/authz-sdk/replay"
	"net/http"
	"time"
)

func (h *Host) registerFederation() {
	m := federation.NewMachine()
	h.admin("POST /admin/federation/providers", func(r *http.Request) (any, []any, error) {
		v, e := body[federation.Provider](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.RegisterProvider(h.DB.domains.Federation, v, "admin")
		if e == nil {
			h.DB.domains.Federation = n
		}
		return n, events(ev), e
	})
	h.admin("POST /admin/federation/invitations", func(r *http.Request) (any, []any, error) {
		v, e := body[federation.Invitation](r)
		if e != nil {
			return nil, nil, e
		}
		n, ev, e := m.CreateInvitation(h.DB.domains.Federation, v, "admin")
		if e == nil {
			h.DB.domains.Federation = n
		}
		return n, events(ev), e
	})
	// Unlike the former integration test, no SignatureVerified boolean comes
	// from the HTTP caller: the host verifies an actual signed ID Token first.
	h.admin("POST /admin/federation/callback", func(r *http.Request) (any, []any, error) {
		v, e := body[struct{ ProviderID, IDToken, Nonce, InviteID string }](r)
		if e != nil {
			return nil, nil, e
		}
		var provider *federation.Provider
		for i := range h.DB.domains.Federation.Providers {
			if h.DB.domains.Federation.Providers[i].ID == v.ProviderID {
				provider = &h.DB.domains.Federation.Providers[i]
				break
			}
		}
		if provider == nil || provider.OIDC == nil {
			return nil, nil, federation.ErrDenied
		}
		c, e := h.verifier.VerifyIDToken(r.Context(), v.IDToken, jose.IDTokenValidation{ClientID: ClientID, Nonce: v.Nonce})
		if e != nil {
			return nil, nil, e
		}
		now := time.Now()
		replayID, e := replay.Key(v.ProviderID, v.Nonce)
		if e != nil {
			return nil, nil, e
		}
		consumption, e := h.challenges.ConsumeChallenge(r.Context(), challenge.Ticket{Purpose: challenge.PurposeOIDCNonce, TenantID: provider.TenantID, BindingID: v.ProviderID, ChallengeID: replayID, ExpiresAt: now.Add(5 * time.Minute)})
		if e != nil {
			return nil, nil, e
		}
		a := federation.ValidatedAssertion{ProviderID: v.ProviderID, Issuer: c.Issuer, Audiences: []string{ClientID}, Algorithm: "RS256", Nonce: c.Nonce, ReplayID: replayID, VerificationID: random(), SignatureVerified: true, ReplayVerified: true, AuthenticatedAt: time.Unix(c.AuthTime, 0), VerifiedAt: now, Claims: map[string][]string{"sub": {c.Subject}}, ChallengeProof: consumption}
		n, req, _, ev, e := m.BeginProvisioning(h.DB.domains.Federation, federation.BeginInput{RequestID: random(), IdentityID: random(), BindingID: random(), ProviderID: v.ProviderID, InviteID: v.InviteID, Assertion: a, ExpiresAt: time.Now().Add(time.Hour)}, "broker")
		if e != nil {
			return nil, nil, e
		}
		if req.AccountID == "" {
			n, ev2, e := m.CompleteProvisioning(n, req.ID, "federated-"+c.Subject, "broker")
			if e != nil {
				return nil, nil, e
			}
			h.DB.domains.Federation = n
			return n, append(events(ev), events(ev2)...), nil
		}
		h.DB.domains.Federation = n
		return n, events(ev), nil
	})
	h.admin("POST /admin/federation/identities/{id}/disable", func(r *http.Request) (any, []any, error) {
		n, ef, ev, e := m.SetIdentityStatus(h.DB.domains.Federation, r.PathValue("id"), federation.IdentityDisabled, "admin")
		if e == nil {
			h.DB.domains.Federation = n
		}
		return ef, events(ev), e
	})
}
