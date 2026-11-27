package store

import (
	"testing"
	"time"
)

// Le date in SQLite sono testo: devono ordinarsi come le date vere.
func TestSQLiteTimeOrdering(t *testing.T) {
	d := sqliteDialect{}
	base := time.Date(2026, 11, 21, 8, 29, 53, 0, time.UTC)
	cases := []time.Time{base, base.Add(130 * time.Millisecond), base.Add(time.Second)}
	for i := 0; i+1 < len(cases); i++ {
		a, b := d.TimeArg(cases[i]).(string), d.TimeArg(cases[i+1]).(string)
		if !(a < b) {
			t.Errorf("ordinamento testuale errato: %q >= %q", a, b)
		}
		back, err := ScanTime(a)
		if err != nil || !back.Equal(cases[i]) {
			t.Errorf("round trip %q -> %v (%v)", a, back, err)
		}
	}
}
