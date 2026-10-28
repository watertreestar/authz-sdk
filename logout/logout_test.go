package logout

import (
	"testing"
	"time"
)

func TestScopesAndPartialGlobalLogout(t *testing.T) {
	p := NewPlanner(WithClock(func() time.Time { return time.Unix(1, 0) }))
	local, err := p.Plan(Request{Scope: ScopeLocal, TenantID: "t", AppID: "a", AccountID: "u", SessionID: "s"}, "u")
	if err != nil || len(local.Effects) != 2 || !local.Complete {
		t.Fatalf("result=%+v err=%v", local, err)
	}
	global, err := p.Plan(Request{Scope: ScopeGlobal, TenantID: "t", AccountID: "u", Provider: ProviderCapability{ProviderID: "p", BrokerSessionID: "b"}}, "u")
	if err != nil || global.Complete || len(global.Effects) != 3 || global.PartialReason == "" {
		t.Fatalf("result=%+v err=%v", global, err)
	}
}

func TestTenantAndBackChannelGlobalLogout(t *testing.T) {
	p := NewPlanner()
	tenant, err := p.Plan(Request{Scope: ScopeTenant, TenantID: "t", AccountID: "u"}, "u")
	if err != nil || len(tenant.Effects) != 2 || !tenant.Complete {
		t.Fatalf("result=%+v err=%v", tenant, err)
	}
	global, err := p.Plan(Request{Scope: ScopeGlobal, TenantID: "t", AccountID: "u", Provider: ProviderCapability{ProviderID: "p", SupportsBackChannel: true}}, "u")
	if err != nil || !global.Complete || len(global.Effects) != 3 {
		t.Fatalf("result=%+v err=%v", global, err)
	}
}
