package oauthflow

import (
	"testing"
	"time"
)

func TestInteractionDecisions(t *testing.T) {
	now := time.Now().UTC()
	zero := int64(0)
	age := int64(30)
	r := AuthorizationRequest{TenantID: "t", RequestedAt: now}
	e := InteractionEvidence{Authentication: SubjectAuthenticationEvidence{TenantID: "t", SubjectID: "a", AuthenticatedAt: now.Add(-time.Minute), Methods: []string{"pwd"}, Assurance: 1}, ConsentApprovedAt: now.Add(-time.Minute)}
	tests := []struct {
		name         string
		prompt       []string
		max          *int64
		action, code string
	}{
		{"normal", nil, nil, "continue", ""}, {"silent", []string{"none"}, nil, "continue", ""},
		{"login", []string{"login"}, nil, "login", ""}, {"zero", nil, &zero, "login", ""},
		{"stale silent", []string{"none"}, &age, "", "login_required"},
		{"consent", []string{"consent"}, nil, "consent", ""}, {"select", []string{"select_account"}, nil, "select_account", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			q := r
			q.Prompt = tt.prompt
			q.MaxAgeSeconds = tt.max
			got, err := DecideInteraction(q, e, now)
			if err != nil || got.Action != tt.action || got.Error != tt.code {
				t.Fatalf("%+v %v", got, err)
			}
		})
	}
	r.Prompt = []string{"none"}
	e.ConsentApprovedAt = time.Time{}
	if d, _ := DecideInteraction(r, e, now); d.Error != "consent_required" {
		t.Fatal(d)
	}
	e.Authentication = SubjectAuthenticationEvidence{}
	if d, _ := DecideInteraction(r, e, now); d.Error != "login_required" {
		t.Fatal(d)
	}
	r.Prompt = []string{"none", "login"}
	if _, err := DecideInteraction(r, e, now); err == nil {
		t.Fatal("mixed none")
	}
}
