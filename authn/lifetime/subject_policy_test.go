package lifetime

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

func TestResolveSubjectPoliciesIsSerializableAndStrict(t *testing.T) {
	sessionTTL, idleTTL, accessTTL, refreshTTL := time.Hour, 10*time.Minute, 5*time.Minute, 24*time.Hour
	maxSessions, allowRefresh := 2, false
	policies := []SubjectCredentialPolicy{
		{Name: "user-default", TenantID: "t1", SubjectType: "user", SubjectID: "u1", SessionTTL: &sessionTTL, AccessTokenTTL: &accessTTL, RefreshTTL: &refreshTTL, MaxActiveSessions: &maxSessions},
		{Name: "admin-browser", TenantID: "t1", AppID: "admin", SubjectType: "user", SubjectID: "u1", SessionKind: "browser", IdleTTL: &idleTTL, AllowRefresh: &allowRefresh, DisabledMethods: []string{"sms"}},
		{Name: "other", TenantID: "t2", SubjectType: "user", SubjectID: "u1", SessionTTL: &sessionTTL},
	}
	if _, err := json.Marshal(policies); err != nil {
		t.Fatal(err)
	}
	layers, err := ResolveSubjectPolicies(SubjectPolicySelection{TenantID: "t1", AppID: "admin", SubjectType: "user", SubjectID: "u1", SessionKind: "browser"}, policies...)
	if err != nil || len(layers) != 2 {
		t.Fatalf("layers=%#v err=%v", layers, err)
	}
	platformTTL := 8 * time.Hour
	resolved, err := (Resolver{}).Resolve(Policy{SessionAbsoluteTTL: &platformTTL, AllowRefresh: func() *bool { value := true; return &value }()}, layers[0], layers[1])
	if err != nil || resolved.SessionAbsoluteTTL != time.Hour || resolved.SessionIdleTTL != idleTTL || resolved.AccessTokenTTL != accessTTL || resolved.AllowRefresh || resolved.RefreshTokenTTL != 0 || !resolved.MethodDisabled("sms") {
		t.Fatalf("resolved=%#v err=%v", resolved, err)
	}
}

func TestResolveSubjectPoliciesRejectsInvalidAndDuplicateNames(t *testing.T) {
	selection := SubjectPolicySelection{TenantID: "t1", SubjectType: "user", SubjectID: "u1"}
	invalidTTL := -time.Second
	if _, err := ResolveSubjectPolicies(selection, SubjectCredentialPolicy{Name: "bad", TenantID: "t1", SubjectType: "user", SubjectID: "u1", SessionTTL: &invalidTTL}); !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("invalid policy err=%v", err)
	}
	policy := SubjectCredentialPolicy{Name: "same", TenantID: "t1", SubjectType: "user", SubjectID: "u1"}
	if _, err := ResolveSubjectPolicies(selection, policy, policy); !errors.Is(err, sdkerr.ErrInvalidArgument) {
		t.Fatalf("duplicate name err=%v", err)
	}
}
