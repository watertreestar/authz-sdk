package rotation

import (
	"testing"
	"time"
)

func TestRotationMigrationRetentionAndCompletion(t *testing.T) {
	now := time.Date(2026, 10, 28, 0, 0, 0, 0, time.UTC)
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, err := m.Schedule(State{}, Plan{ID: "p", Kind: MaterialPepper, ScheduledAt: now, RetainUntil: now.Add(time.Hour), TotalRecords: 2}, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, effects, _, err := m.Begin(s, "p", "a")
	if err != nil || effects[0].Type != EffectPrepareMaterial {
		t.Fatalf("effects=%+v err=%v", effects, err)
	}
	s, _, _, err = m.Prepared(s, "p", "new", []string{"old"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	s, effects, _, err = m.Activated(s, "p", "a")
	if err != nil || s.Plans[0].Phase != PhaseMigrating || len(effects) != 2 {
		t.Fatalf("state=%+v effects=%+v err=%v", s, effects, err)
	}
	s, _, _, err = m.RecordMigration(s, "p", 2, 0, 0, "a")
	if err != nil || s.Plans[0].Phase != PhaseRetaining {
		t.Fatalf("state=%+v err=%v", s, err)
	}
	now = now.Add(time.Hour)
	s, effects, _, err = m.Complete(s, "p", "a")
	if err != nil || s.Plans[0].Phase != PhaseCompleted || effects[0].Type != EffectRetireOldMaterial {
		t.Fatalf("state=%+v effects=%+v err=%v", s, effects, err)
	}
}
func TestRotationFailureRetry(t *testing.T) {
	now := time.Now()
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, _ := m.Schedule(State{}, Plan{ID: "p", Kind: MaterialSigningKey, ScheduledAt: now, RetainUntil: now.Add(time.Hour)}, "a")
	s, _, _, _ = m.Begin(s, "p", "a")
	s, _, err := m.Fail(s, "p", "kms unavailable", "a")
	if err != nil {
		t.Fatal(err)
	}
	s, effects, _, err := m.Retry(s, "p", "a")
	if err != nil || s.Plans[0].RetryCount != 1 || effects[0].Type != EffectPrepareMaterial {
		t.Fatalf("state=%+v effects=%+v err=%v", s, effects, err)
	}
}

func TestCancelAndEmergencyRevoke(t *testing.T) {
	now := time.Now()
	m := NewMachine(WithClock(func() time.Time { return now }))
	s, _, _ := m.Schedule(State{}, Plan{ID: "cancel", Kind: MaterialDigestKey, ScheduledAt: now.Add(time.Hour), RetainUntil: now.Add(2 * time.Hour)}, "a")
	s, _, err := m.Cancel(s, "cancel", "a")
	if err != nil || s.Plans[0].Phase != PhaseCancelled {
		t.Fatalf("state=%+v err=%v", s, err)
	}
	s, _, _ = m.Schedule(s, Plan{ID: "rotate", Kind: MaterialDigestKey, ScheduledAt: now, RetainUntil: now.Add(time.Hour)}, "a")
	s, _, _, _ = m.Begin(s, "rotate", "a")
	s, _, _, _ = m.Prepared(s, "rotate", "new", []string{"old"}, "a")
	_, effects, events, err := m.EmergencyRevoke(s, "rotate", []string{"old"}, "a")
	if err != nil || effects[0].Type != EffectEmergencyRevoke || len(events) != 1 {
		t.Fatalf("effects=%+v events=%+v err=%v", effects, events, err)
	}
}
