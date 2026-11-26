package loginflow

import (
	"context"
	"errors"
	"testing"

	"github.com/watertreestar/authz-sdk/authn/loginstate"
)

func TestFinalizedLoginRequiresAllGuardCoverage(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	f := prepared(t, s, request(1), m, issuer, now)
	plan := f.Plan()
	if err := ValidateLoginPlan(plan); err != nil {
		t.Fatal(err)
	}
	for i := range plan.Metadata.ExpectedVersions {
		p := plan.Clone()
		p.Metadata.ExpectedVersions = append(p.Metadata.ExpectedVersions[:i], p.Metadata.ExpectedVersions[i+1:]...)
		if ValidateLoginPlan(p) == nil {
			t.Fatal("missing guard accepted", i)
		}
	}
	for name, mutate := range map[string]func(*Plan){
		"proof consumption": func(p *Plan) { p.Changes.LoginProofs[0].Consumed = false },
		"group update":      func(p *Plan) { p.Changes.AdmissionGroups[0].Version++ },
		"no groups":         func(p *Plan) { p.Changes.AdmissionGroups = nil },
		"no audit":          func(p *Plan) { p.AuditEvents = nil },
		"no read guard":     func(p *Plan) { p.Metadata.ReadGuards = nil },
		"no family":         func(p *Plan) { p.Changes.FamilyRoots = nil },
		"no token":          func(p *Plan) { p.Changes.Tokens.Tokens = nil },
	} {
		t.Run(name, func(t *testing.T) {
			p := plan.Clone()
			mutate(&p)
			if ValidateLoginPlan(p) == nil {
				t.Fatal("incomplete plan accepted")
			}
		})
	}
}

func TestCommittedOperationCannotPublishAnotherCandidate(t *testing.T) {
	s, m, issuer, _, now := fixture(t)
	host := newHost(s, now)
	a := prepared(t, s, request(1), m, issuer, now)
	b := prepared(t, s, request(1), m, issuer, now)
	if _, err := CommitAndPublishLogin(context.Background(), host, a); err != nil {
		t.Fatal(err)
	}
	result, err := CommitAndPublishLogin(context.Background(), host, b)
	if err == nil || result != (LoginTokens{}) {
		t.Fatal("replayed operation published other candidate")
	}
	if !errors.Is(err, loginstate.ErrCommitUnknown) && !errors.Is(err, loginstate.ErrReauthenticationRequired) {
		t.Fatal(err)
	}
	if len(host.events) != 2 || len(host.state.SessionRoots) != 1 {
		t.Fatal("operation reapplied")
	}
}
