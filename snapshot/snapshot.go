// Package snapshot defines format-version contracts for host-persisted SDK
// state. It does not choose a serialization format or provide a store.
package snapshot

import (
	"errors"
	"fmt"

	"github.com/watertreestar/authz-sdk/sdkerr"
)

type SchemaVersion uint32

var (
	ErrInvalidSnapshot    = sdkerr.New(sdkerr.CodeSnapshotInvalid, sdkerr.ClassInvalidArgument, "invalid snapshot")
	ErrUnsupportedVersion = sdkerr.New(sdkerr.CodeSnapshotVersionUnsupported, sdkerr.ClassFailedPrecondition, "unsupported snapshot schema version")
	ErrMigrationFailed    = sdkerr.New(sdkerr.CodeSnapshotMigrationFailed, sdkerr.ClassFailedPrecondition, "snapshot migration failed")
)

// Envelope carries the storage-format version separately from any business or
// CAS Version contained in State.
type Envelope[T any] struct {
	SchemaVersion SchemaVersion `json:"schema_version"`
	State         T             `json:"state"`
}

type StateValidator[T any] func(T) error

// Validate rejects missing, older, and future versions. Hosts must validate an
// envelope after decoding and before passing State to an SDK state machine.
func Validate[T any](envelope Envelope[T], supported SchemaVersion, validate StateValidator[T]) error {
	if supported == 0 || envelope.SchemaVersion == 0 {
		return ErrInvalidSnapshot
	}
	if envelope.SchemaVersion != supported {
		return fmt.Errorf("%w: got %d, support %d", ErrUnsupportedVersion, envelope.SchemaVersion, supported)
	}
	if validate != nil {
		if err := validate(envelope.State); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidSnapshot, err)
		}
	}
	return nil
}

// Migrator is implemented as a pure transformation by the SDK/domain package.
// It must not read or write host storage.
type Migrator[T any] interface {
	MigrateSnapshot(Envelope[T], SchemaVersion) (Envelope[T], error)
}

type MigratorFunc[T any] func(Envelope[T], SchemaVersion) (Envelope[T], error)

func (f MigratorFunc[T]) MigrateSnapshot(envelope Envelope[T], target SchemaVersion) (Envelope[T], error) {
	return f(envelope, target)
}

// Migrate upgrades a known older envelope and validates the exact target. A
// future version is never passed to the migrator and always fails closed.
func Migrate[T any](envelope Envelope[T], target SchemaVersion, migrator Migrator[T], validate StateValidator[T]) (Envelope[T], error) {
	if target == 0 || envelope.SchemaVersion == 0 {
		return Envelope[T]{}, ErrInvalidSnapshot
	}
	if envelope.SchemaVersion > target {
		return Envelope[T]{}, fmt.Errorf("%w: got %d, support %d", ErrUnsupportedVersion, envelope.SchemaVersion, target)
	}
	if envelope.SchemaVersion == target {
		return envelope, Validate(envelope, target, validate)
	}
	if migrator == nil {
		return Envelope[T]{}, ErrUnsupportedVersion
	}
	next, err := migrator.MigrateSnapshot(envelope, target)
	if err != nil {
		if errors.Is(err, ErrUnsupportedVersion) {
			return Envelope[T]{}, err
		}
		return Envelope[T]{}, fmt.Errorf("%w: %v", ErrMigrationFailed, err)
	}
	if next.SchemaVersion != target {
		return Envelope[T]{}, fmt.Errorf("%w: migration returned version %d", ErrMigrationFailed, next.SchemaVersion)
	}
	if err := Validate(next, target, validate); err != nil {
		return Envelope[T]{}, fmt.Errorf("%w: %v", ErrMigrationFailed, err)
	}
	return next, nil
}
