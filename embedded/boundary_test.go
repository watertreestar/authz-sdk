package embedded

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func TestCanonicalOriginsAndProtocolResourceEncoding(t *testing.T) {
	for _, o := range []string{"https://reports.example", "https://localhost:8443", "https://[::1]:8443", "https://127.0.0.1"} {
		if !ValidOrigin(o) {
			t.Fatal(o)
		}
	}
	for _, o := range []string{"http://reports.example", "https://*.example", "https://reports.example/", "https://reports.example:443", "https://reports.example:", "https://Reports.example", "https://reports.example?x=1", "https://user@reports.example", "https://reports.example;evil", "https://reports.example:99999", "https://127.1", "https://example..com", "https://[fe80::1%25eth0]", "https://例子.测试"} {
		if ValidOrigin(o) {
			t.Fatal("noncanonical origin", o)
		}
		if _, err := FrameAncestors([]string{o}); err == nil {
			t.Fatal("unsafe CSP origin", o)
		}
	}
	f := setup(t)
	capability := f.request.Capabilities[0]
	data, err := json.Marshal(capability)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Capability
	if err = json.Unmarshal(data, &decoded); err != nil || !contains([]Capability{capability}, decoded) {
		t.Fatal(string(data), err)
	}
	if err = json.Unmarshal([]byte(`{"permission":"report.read","resource":{"tenant_id":"tenant","app_id":"reports","kind":"report","id":"42","attributes":{}}}`), &decoded); err == nil {
		t.Fatal("uncontrolled attributes in wire format")
	}
}
func TestExchangeCommitFenceAndCancelledReads(t *testing.T) {
	f := setup(t)
	c := f.issue(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.service.Exchange(ctx, f.exchange(c)); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	f.store.now = c.ExpiresAt.Add(-time.Nanosecond)
	g, err := f.service.Exchange(context.Background(), f.exchange(c))
	if err != nil {
		t.Fatal(err)
	}
	if err = f.check(g); err != nil {
		t.Fatal(err)
	}
	// A corrupt authoritative relationship cannot attach an unrelated launch.
	bad := f.store.grants[g.ID]
	bad.LaunchID = "another"
	f.store.grants[g.ID] = bad
	if err = f.check(g); err == nil {
		t.Fatal("detached grant accepted")
	}
}

func TestRevocationIsIdempotentAfterConfirmedOwnership(t *testing.T) {
	f := setup(t)
	c, g := f.grant(t)
	for _, target := range []struct {
		id    string
		grant bool
	}{{g.ID, true}, {c.ID, false}} {
		if err := f.service.Revoke(context.Background(), f.input, f.store.app.Scope, target.id, target.grant); err != nil {
			t.Fatal(err)
		}
		commits := f.store.commits
		if err := f.service.Revoke(context.Background(), f.input, f.store.app.Scope, target.id, target.grant); err != nil {
			t.Fatal(err)
		}
		if commits != f.store.commits {
			t.Fatal("repeated revocation emitted another transition")
		}
	}
}
