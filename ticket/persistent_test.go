package ticket

import (
	"testing"
	"time"
)

func TestPersistentAccessIsExplicitAndStillRevocable(t *testing.T) {
	_, s, b := ticketFixture(t)
	for _, kind := range []Kind{SingleUse, Access} {
		if _, err := Prepare(b, kind, s.now, time.Time{}); err == nil {
			t.Fatal("finite credential became permanent", kind)
		}
	}
	d, err := Prepare(b, PersistentAccess, s.now, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	r := d.Record()
	c, err := d.Publish(func(Record) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	later := s.now.Add(1000 * 24 * time.Hour)
	if err = Verify(r, c.Value, b, later); err != nil {
		t.Fatal(err)
	}
	if _, err = Use(r, c.Value, b, later); err == nil {
		t.Fatal("permanent access treated as single-use")
	}
	r, err = Revoke(r, later)
	if err != nil {
		t.Fatal(err)
	}
	if err = Verify(r, c.Value, b, later); err == nil {
		t.Fatal("revoked access accepted")
	}
}
