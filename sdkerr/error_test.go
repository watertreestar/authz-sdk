package sdkerr

import (
	"errors"
	"fmt"
	"testing"
)

func TestCodeAndClassSurviveWrapping(t *testing.T) {
	sentinel := New(CodeAuthInvalidCredentials, ClassUnauthenticated, "invalid credentials")
	err := fmt.Errorf("outer: %w", sentinel)
	if CodeOf(err) != CodeAuthInvalidCredentials || ClassOf(err) != ClassUnauthenticated || !errors.Is(err, sentinel) {
		t.Fatalf("code=%q class=%q err=%v", CodeOf(err), ClassOf(err), err)
	}
}

func TestUnknownErrorDefaults(t *testing.T) {
	if CodeOf(errors.New("plain")) != CodeUnknown || ClassOf(nil) != ClassInternal {
		t.Fatal("unexpected fallback")
	}
}

func TestErrorDefaultsAndNilReceiver(t *testing.T) {
	value := New("", "", "")
	if value.SDKErrorCode() != CodeUnknown || value.SDKErrorClass() != ClassInternal {
		t.Fatalf("value=%#v", value)
	}
	var nilError *Error
	if nilError.Error() != "" || nilError.SDKErrorCode() != CodeUnknown || nilError.SDKErrorClass() != ClassInternal {
		t.Fatal("nil receiver contract")
	}
	if CodeOf(errors.New("plain")) != CodeUnknown || ClassOf(errors.New("plain")) != ClassInternal {
		t.Fatal("plain error mapping")
	}
}
