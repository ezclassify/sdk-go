package main

import "testing"

func TestSemverOrderingFollowsPrecedenceRules(t *testing.T) {
	ordered := []string{
		"v0.0.0-20200101000000-aaaaaaaaaaaa",
		"v0.0.0-20210101000000-bbbbbbbbbbbb",
		"v0.0.0",
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.beta",
		"v1.0.0-beta.2",
		"v1.0.0-beta.11",
		"v1.0.0-rc.1",
		"v1.0.0",
		"v1.0.1",
		"v1.2.0",
		"v2.0.0+incompatible",
		"v10.0.0",
	}
	for i := range ordered {
		for j := range ordered {
			a, err := parseSemver(ordered[i])
			if err != nil {
				t.Fatal(err)
			}
			b, err := parseSemver(ordered[j])
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := a.compare(b); got != want {
				t.Fatalf("compare(%s, %s) = %d, want %d", ordered[i], ordered[j], got, want)
			}
		}
	}
}

func TestSemverTreatsGoAndOSVSpellingsAlike(t *testing.T) {
	a, _ := parseSemver("v1.2.3")
	b, err := parseSemver("1.2.3")
	if err != nil || a.compare(b) != 0 {
		t.Fatalf("the v prefix must not change a version: %v", err)
	}
	c, _ := parseSemver("v2.0.0+incompatible")
	d, _ := parseSemver("2.0.0")
	if c.compare(d) != 0 {
		t.Fatal("+incompatible is build metadata and must not change precedence")
	}
}

func TestSemverRefusesStringsThatAreNotVersions(t *testing.T) {
	for _, bad := range []string{"", "v1", "v1.2", "v1.2.x", "v01.2.3", "1.2.3.4", "v1.2.3-", "v1.2.3-a..b", "v-1.2.3", "latest"} {
		if _, err := parseSemver(bad); err == nil {
			t.Errorf("%q must not parse", bad)
		}
	}
}
