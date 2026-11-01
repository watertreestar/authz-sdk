package snapshot

import (
	"errors"
	"fmt"
	"testing"
)

type state struct {
	Version uint64 `json:"version"`
	Name    string `json:"name"`
}

func validateState(value state) error {
	if value.Version == 0 || value.Name == "" {
		return fmt.Errorf("missing state fields")
	}
	return nil
}

func TestValidateSeparatesSchemaAndStateVersion(t *testing.T) {
	envelope := Envelope[state]{SchemaVersion: 2, State: state{Version: 99, Name: "tenant"}}
	if err := Validate(envelope, 2, validateState); err != nil {
		t.Fatal(err)
	}
	for _, value := range []Envelope[state]{{State: envelope.State}, {SchemaVersion: 1, State: envelope.State}, {SchemaVersion: 3, State: envelope.State}} {
		if err := Validate(value, 2, validateState); err == nil {
			t.Fatalf("accepted %#v", value)
		}
	}
}

func TestMigrateRejectsFutureAndValidatesOutput(t *testing.T) {
	future := Envelope[state]{SchemaVersion: 3, State: state{Version: 1, Name: "tenant"}}
	called := false
	migrator := MigratorFunc[state](func(value Envelope[state], target SchemaVersion) (Envelope[state], error) {
		called = true
		value.SchemaVersion = target
		return value, nil
	})
	if _, err := Migrate(future, 2, migrator, validateState); !errors.Is(err, ErrUnsupportedVersion) || called {
		t.Fatalf("err=%v called=%v", err, called)
	}
	old := Envelope[state]{SchemaVersion: 1, State: state{Version: 1, Name: "tenant"}}
	upgraded, err := Migrate(old, 2, migrator, validateState)
	if err != nil || upgraded.SchemaVersion != 2 || !called {
		t.Fatalf("upgraded=%#v err=%v called=%v", upgraded, err, called)
	}
	bad := MigratorFunc[state](func(value Envelope[state], _ SchemaVersion) (Envelope[state], error) { return value, nil })
	if _, err := Migrate(old, 2, bad, validateState); !errors.Is(err, ErrMigrationFailed) {
		t.Fatalf("err=%v", err)
	}
}
