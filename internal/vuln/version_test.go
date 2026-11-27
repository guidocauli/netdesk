// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package vuln

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"
)

// I file pairs-*.txt contengono coppie di versioni reali (dal database OSV e
// dai pacchetti installati) con l'esito calcolato da dpkg --compare-versions
// e da rpm.vercmp.
func checkPairs(t *testing.T, file string, cmp func(a, b string) int) {
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n, bad := 0, 0
	for sc.Scan() {
		p := strings.Fields(sc.Text())
		if len(p) != 3 {
			continue
		}
		want, _ := strconv.Atoi(p[2])
		n++
		if got := cmp(p[0], p[1]); got != want {
			if bad++; bad <= 20 {
				t.Errorf("%s ? %s = %d, atteso %d", p[0], p[1], got, want)
			}
		}
	}
	if n < 5000 {
		t.Fatalf("solo %d coppie", n)
	}
}

func TestCompareDebAgainstDpkg(t *testing.T) { checkPairs(t, "testdata/pairs-deb.txt", CompareDeb) }
func TestCompareRPMAgainstRpm(t *testing.T)  { checkPairs(t, "testdata/pairs-rpm.txt", CompareRPM) }

func TestCompareCases(t *testing.T) {
	deb := []struct {
		a, b string
		want int
	}{
		{"1.0~rc1", "1.0", -1}, {"1.0", "1.0+b1", -1}, {"1:0.9", "2.0", 1}, {"0:1.0", "1.0", 0},
		{"1.0-1~bpo12+1", "1.0-1", -1}, {"1.0-1", "1.0-1+deb12u1", -1}, {"1.0~~", "1.0~", -1},
		{"9.2p1-2+deb12u3", "1:9.2p1-2+deb12u3", -1}, {"2.36-9+deb12u10", "2.36-9+deb12u4", 1},
	}
	for _, c := range deb {
		if got := CompareDeb(c.a, c.b); got != c.want {
			t.Errorf("deb %s ? %s = %d, atteso %d", c.a, c.b, got, c.want)
		}
		if got := CompareDeb(c.b, c.a); got != -c.want {
			t.Errorf("deb non simmetrico: %s ? %s = %d", c.b, c.a, got)
		}
	}
	rpm := []struct {
		a, b string
		want int
	}{
		{"1.0~rc1", "1.0", -1}, {"1.0^git1", "1.0", 1}, {"1.0^git1", "1.0.1", -1}, {"1.0-1.el9_3", "1.0-1.el9_3.alma", -1},
		{"0:3.0.7-27.el9", "3.0.7-27.el9", 0}, {"1:3.0.7-1.el9", "3.0.8-1.el9", 1}, {"1.01-1", "1.1-1", 0},
		{"8.7p1-38.el9_4.1", "8.7p1-38.el9_4.4", -1}, {"2.0", "2.0a", -1},
	}
	for _, c := range rpm {
		if got := CompareRPM(c.a, c.b); got != c.want {
			t.Errorf("rpm %s ? %s = %d, atteso %d", c.a, c.b, got, c.want)
		}
		if got := CompareRPM(c.b, c.a); got != -c.want {
			t.Errorf("rpm non simmetrico: %s ? %s = %d", c.b, c.a, got)
		}
	}
}
