package loginflow

import (
	"reflect"
	"testing"

	"github.com/watertreestar/authz-sdk/audit"
	"github.com/watertreestar/authz-sdk/authn"
	"github.com/watertreestar/authz-sdk/authn/loginstate"
	"github.com/watertreestar/authz-sdk/authn/session"
	"github.com/watertreestar/authz-sdk/credential/refresh"
	"github.com/watertreestar/authz-sdk/oauthflow"
	"github.com/watertreestar/authz-sdk/oidc"
)

func TestPlanCloneDoesNotShareMutableSnapshots(t *testing.T) {
	p := Plan{Metadata: loginstate.PlanMetadata{ExpectedVersions: []loginstate.VersionGuard{{ID: "guard"}}}, Changes: Changes{
		Sessions:     &session.State{Records: []session.Record{{ID: "s", Principal: authn.Principal{Attributes: map[string]any{"department": "finance"}}, Scopes: []string{"read"}}}},
		Refresh:      &refresh.State{Families: []refresh.Family{{ID: "f", Scopes: []string{"read"}}}},
		Tokens:       &oidc.TokenState{Tokens: []oidc.TokenRecord{{ID: "t", Audience: []string{"api"}}}},
		OAuth:        &oauthflow.State{Clients: []oauthflow.ClientDefinition{{ID: "c", AllowedScopes: []string{"read"}}}},
		SessionRoots: []loginstate.SessionRoot{{Binding: loginstate.Binding{SessionID: "s"}}},
		FamilyRoots:  []loginstate.FamilyRoot{{Binding: loginstate.Binding{FamilyID: "f"}}},
	}, AuditEvents: []audit.Event{{Details: map[string]string{"reason": "login"}}}, OutboxEvents: []OutboxEvent{{ID: "event"}}}
	before := p.Clone()
	candidate := p.Clone()
	candidate.Metadata.ExpectedVersions[0].ID = "other"
	candidate.Changes.Sessions.Records[0].Scopes[0] = "write"
	candidate.Changes.Sessions.Records[0].Principal.Attributes["department"] = "other"
	candidate.Changes.Refresh.Families[0].Scopes[0] = "write"
	candidate.Changes.Tokens.Tokens[0].Audience[0] = "other"
	candidate.Changes.OAuth.Clients[0].AllowedScopes[0] = "write"
	candidate.Changes.SessionRoots[0].Binding.SessionID = "other"
	candidate.Changes.FamilyRoots[0].Binding.FamilyID = "other"
	candidate.AuditEvents[0].Details["reason"] = "other"
	candidate.OutboxEvents[0].ID = "other"
	if !reflect.DeepEqual(p.Clone(), before) {
		t.Fatal("candidate mutation escaped into original plan")
	}
}
