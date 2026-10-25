package audit

import (
	"testing"
	"time"
)

func TestEventCloneAndValidation(t *testing.T) {
	event := Event{Category: CategoryAuthentication, Action: "login", Outcome: OutcomeSuccess, At: time.Now(), Details: map[string]string{"method": "password"}}
	if !event.Valid() {
		t.Fatal("valid event rejected")
	}
	clone := event.Clone()
	clone.Details["method"] = "changed"
	if event.Details["method"] != "password" {
		t.Fatal("event details mutated")
	}
}

func TestCloneEventsIsolated(t *testing.T) {
	source := []Event{{Category: CategorySession, Action: "created", Outcome: OutcomeSuccess, At: time.Now(), Details: map[string]string{"a": "b"}}}
	cloned := Clone(source)
	cloned[0].Details["a"] = "c"
	if source[0].Details["a"] != "b" {
		t.Fatal("源事件被修改")
	}
}
