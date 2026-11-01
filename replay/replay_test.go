package replay

import (
	"errors"
	"testing"
	"time"
)

func TestKeyIsScopedAndUnambiguous(t *testing.T) {
	left, err := Key("ab", "c")
	if err != nil {
		t.Fatal(err)
	}
	right, err := Key("a", "bc")
	if err != nil {
		t.Fatal(err)
	}
	if left == right {
		t.Fatal("component boundaries were lost")
	}
	if _, err := Key("a", " "); !errors.Is(err, ErrInvalidReservation) {
		t.Fatalf("err=%v", err)
	}
}

func TestValidateReservation(t *testing.T) {
	if err := ValidateReservation(NamespaceHMACNonce, "key", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := ValidateReservation("", "key", time.Now()); !errors.Is(err, ErrInvalidReservation) {
		t.Fatalf("err=%v", err)
	}
}
