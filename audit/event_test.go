package audit

import (
	"errors"
	"testing"
	"time"
)

func TestEventCloneAndValidation(t *testing.T) {
	event := Event{SchemaVersion: SchemaVersion, Category: CategoryAuthentication, Action: "login", Outcome: OutcomeSuccess, At: time.Now(), Details: map[string]string{"method": "password"}}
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
	source := []Event{{SchemaVersion: SchemaVersion, Category: CategorySession, Action: "created", Outcome: OutcomeSuccess, At: time.Now(), Details: map[string]string{"a": "b"}}}
	cloned := Clone(source)
	cloned[0].Details["a"] = "c"
	if source[0].Details["a"] != "b" {
		t.Fatal("源事件被修改")
	}
}

func TestEventMetadataEnrichment(t *testing.T) {
	event := Event{SchemaVersion: SchemaVersion, Category: CategoryAuthorization, Action: "authorize", Outcome: OutcomeSuccess, At: time.Now()}
	enriched := event.WithMetadata(Metadata{EventID: "e1", RequestID: "r1", CorrelationID: "c1", TraceID: "t1", SourceIP: "127.0.0.1", UserAgent: "test", AuthenticationMethods: []string{"password"}, Assurance: 2})
	if enriched.EventID != "e1" || enriched.RequestID != "r1" || enriched.CorrelationID != "c1" || enriched.TraceID != "t1" || enriched.SourceIP != "127.0.0.1" || enriched.UserAgent != "test" || enriched.Assurance != 2 || len(enriched.AuthenticationMethods) != 1 {
		t.Fatalf("event=%#v", enriched)
	}
	clone := enriched.Clone()
	clone.AuthenticationMethods[0] = "changed"
	if enriched.AuthenticationMethods[0] != "password" {
		t.Fatal("authentication methods were not cloned")
	}
}

func TestEventValidateSchemaVersion(t *testing.T) {
	event := Event{SchemaVersion: SchemaVersion, Category: CategoryAuthorization, Action: "authorize", Outcome: OutcomeSuccess, At: time.Now()}
	if err := event.Validate(); err != nil {
		t.Fatal(err)
	}
	event.SchemaVersion = 0
	if err := event.Validate(); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("missing schema err=%v", err)
	}
	event.SchemaVersion = SchemaVersion + 1
	if err := event.Validate(); !errors.Is(err, ErrUnsupportedSchema) {
		t.Fatalf("future schema err=%v", err)
	}
}
