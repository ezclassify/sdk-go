package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// osvStandIn plays OSV. records maps "<module>@<version>" to the vulns the
// query answers with; details maps an id to its own record.
type osvStandIn struct {
	mu      sync.Mutex
	records map[string][]any
	details map[string]any
	// raw, when set, is the body every query gets; status, when set, its code.
	raw    string
	status int
	// endless makes every query answer with another page.
	endless bool
	queries []string
}

func (o *osvStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.status != 0 {
		http.Error(w, "down", o.status)
		return
	}
	if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
		detail, found := o.details[id]
		if !found {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(detail)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var query struct {
		Version string
		Package struct{ Name, Ecosystem string }
	}
	if r.URL.Path != "/v1/query" || json.Unmarshal(raw, &query) != nil || query.Package.Ecosystem != "Go" {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	key := query.Package.Name + "@" + query.Version
	o.queries = append(o.queries, key)
	switch {
	case o.raw != "":
		_, _ = w.Write([]byte(o.raw))
	case o.endless:
		_, _ = w.Write([]byte(`{"vulns":[],"next_page_token":"more"}`))
	default:
		body := map[string]any{}
		if records := o.records[key]; len(records) > 0 {
			body["vulns"] = records
		}
		_ = json.NewEncoder(w).Encode(body)
	}
}

func ev(kind, version string) map[string]string { return map[string]string{kind: version} }

func semverRange(events ...map[string]string) map[string]any {
	if events == nil {
		events = []map[string]string{}
	}
	return map[string]any{"type": "SEMVER", "events": events}
}

func entryFor(name string, ranges ...any) map[string]any {
	return map[string]any{"package": map[string]string{"name": name, "ecosystem": "Go"}, "ranges": ranges}
}

func gitRange() map[string]any {
	return map[string]any{"type": "GIT", "events": []map[string]string{ev("introduced", "0")}}
}

func libPackage() map[string]string {
	return map[string]string{"name": "example.com/lib", "ecosystem": "Go"}
}

func advisory(id string, entries ...any) map[string]any {
	return map[string]any{"id": id, "affected": entries}
}

// fixesTo is the common advisory: affected from the start until a fix.
func fixesTo(id, fixed string) map[string]any {
	return advisory(id, entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", fixed))))
}

func judge(t *testing.T, osv *osvStandIn, replaced, candidate string) (*securityFix, error) {
	t.Helper()
	server := httptest.NewServer(osv)
	t.Cleanup(server.Close)
	return judgeFix(context.Background(), newOSVClient(server.Client(), server.URL), module{Path: "example.com/lib", Version: candidate}, []string{replaced})
}

func TestFixIsAdmittedWithTheFixedVersionThatCoversTheCandidate(t *testing.T) {
	osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.1")}}}
	fix, err := judge(t, osv, "v1.0.0", "v1.0.1")
	if err != nil || fix == nil || fix.fixedIn["GHSA-a"] != "1.0.1" {
		t.Fatalf("a candidate at the fixed version must be admitted, got %v, %v", fix, err)
	}
}

func TestFixCreditsOnlyTheIntervalThatContainsTheReplacedVersion(t *testing.T) {
	two := advisory("GHSA-two", entryFor("example.com/lib",
		semverRange(ev("introduced", "0"), ev("fixed", "1.0.1"), ev("introduced", "2.0.0"), ev("fixed", "2.0.5"))))
	records := map[string][]any{
		"example.com/lib@v2.0.1": {two},
		"example.com/lib@v1.0.0": {two},
	}
	cases := []struct {
		name, replaced, candidate string
		want                      bool
	}{
		{"fix of the second interval", "v2.0.1", "v2.0.5", true},
		{"below the second interval's fix", "v2.0.1", "v2.0.3", false},
		{"first interval's fix does not cover the second", "v2.0.1", "v1.0.1", false},
		{"candidate inside the other interval", "v1.0.0", "v2.0.1", false},
		{"first interval fixed and candidate outside both", "v1.0.0", "v2.0.5", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fix, err := judge(t, &osvStandIn{records: records}, c.replaced, c.candidate)
			if err != nil || (fix != nil) != c.want {
				t.Fatalf("admitted = %v, want %v (err %v)", fix != nil, c.want, err)
			}
		})
	}
}

func TestFixRefusesWhenTheCandidateIsInsideAnotherEntryOfTheAdvisory(t *testing.T) {
	record := advisory("GHSA-b",
		entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", "1.0.1"))),
		entryFor("example.com/lib", semverRange(ev("introduced", "1.0.1"), ev("fixed", "1.5.0"))))
	fix, err := judge(t, &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {record}}}, "v1.0.0", "v1.0.1")
	if err != nil || fix != nil {
		t.Fatalf("a candidate another entry still covers must be refused, got %v, %v", fix, err)
	}
}

func TestFixRefusesAdvisoriesWithoutFixedEvidence(t *testing.T) {
	cases := map[string]map[string]any{
		"open interval":      advisory("GHSA-open", entryFor("example.com/lib", semverRange(ev("introduced", "0")))),
		"last_affected only": advisory("GHSA-last", entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("last_affected", "1.0.0")))),
		"limit only":         advisory("GHSA-limit", entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("limit", "1.0.1")))),
		"version list only": advisory("GHSA-list", map[string]any{
			"package":  map[string]string{"name": "example.com/lib", "ecosystem": "Go"},
			"versions": []string{"1.0.0"},
		}),
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			fix, err := judge(t, &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {record}}}, "v1.0.0", "v1.0.1")
			if err != nil || fix != nil {
				t.Fatalf("no fixed event closes the interval, so there is no evidence: %v, %v", fix, err)
			}
		})
	}
}

func TestFixRefusesWhenAnEntryForThePackageCannotBeEvaluated(t *testing.T) {
	good := entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", "1.0.1")))
	cases := map[string]map[string]any{
		"git only":         advisory("GHSA-g", good, entryFor("example.com/lib", gitRange())),
		"unparseable list": advisory("GHSA-l", good, map[string]any{"package": libPackage(), "versions": []string{"latest"}}),
		"unparseable":      advisory("GHSA-u", good, entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", "soon")))),
		"no introduced":    advisory("GHSA-n", good, entryFor("example.com/lib", semverRange(ev("fixed", "5.0.0")))),
		"unknown event":    advisory("GHSA-e", good, entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("patched", "1.0.1")))),
		"empty events":     advisory("GHSA-x", good, entryFor("example.com/lib", semverRange())),
		"fixed before any": advisory("GHSA-f", good, entryFor("example.com/lib", semverRange(ev("fixed", "0.5.0"), ev("introduced", "1.0.0")))),
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			fix, err := judge(t, &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {record}}}, "v1.0.0", "v1.0.1")
			if err != nil || fix != nil {
				t.Fatalf("an advisory with an unevaluable entry is unresolved and must be refused: %v, %v", fix, err)
			}
		})
	}
}

func TestFixIgnoresAdvisoriesThatDoNotNameThisPackageAndEcosystem(t *testing.T) {
	other := advisory("GHSA-other", entryFor("example.com/other", semverRange(ev("introduced", "0"), ev("fixed", "1.0.1"))))
	wrongEcosystem := advisory("GHSA-npm", map[string]any{
		"package": map[string]string{"name": "example.com/lib", "ecosystem": "npm"},
		"ranges":  []any{semverRange(ev("introduced", "0"), ev("fixed", "1.0.1"))},
	})
	osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {other, wrongEcosystem}}}
	if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
		t.Fatalf("advisories about other packages are no evidence: %v, %v", fix, err)
	}
}

func TestFixRefusesWhenTheCandidateHasItsOwnAdvisory(t *testing.T) {
	osv := &osvStandIn{records: map[string][]any{
		"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.1")},
		"example.com/lib@v1.0.1": {fixesTo("GHSA-c", "1.0.2")},
	}}
	if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
		t.Fatalf("a candidate with an advisory is not a fix: %v, %v", fix, err)
	}
}

func TestFixDropsWithdrawnAdvisoriesAndCompletesRecordsFromTheirDetail(t *testing.T) {
	t.Run("withdrawn in the query", func(t *testing.T) {
		withdrawn := fixesTo("GHSA-w", "1.0.1")
		withdrawn["withdrawn"] = "2026-01-01T00:00:00Z"
		osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {withdrawn}}}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
			t.Fatalf("a withdrawn advisory is no evidence: %v, %v", fix, err)
		}
	})
	t.Run("withdrawn in the detail", func(t *testing.T) {
		detail := fixesTo("GHSA-d", "1.0.1")
		detail["withdrawn"] = "2026-01-01T00:00:00Z"
		osv := &osvStandIn{
			records: map[string][]any{"example.com/lib@v1.0.0": {map[string]any{"id": "GHSA-d"}}},
			details: map[string]any{"GHSA-d": detail},
		}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
			t.Fatalf("a record the detail withdraws is no evidence: %v, %v", fix, err)
		}
	})
	t.Run("completed from the detail", func(t *testing.T) {
		osv := &osvStandIn{
			records: map[string][]any{"example.com/lib@v1.0.0": {map[string]any{"id": "GHSA-d"}}},
			details: map[string]any{"GHSA-d": fixesTo("GHSA-d", "1.0.1")},
		}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix == nil {
			t.Fatalf("the detail supplies the evidence: %v, %v", fix, err)
		}
	})
	for name, detail := range map[string]any{
		"mismatched id":     fixesTo("GHSA-other", "1.0.1"),
		"affected not list": map[string]any{"id": "GHSA-d", "affected": "yes"},
		"no affected":       map[string]any{"id": "GHSA-d"},
		"not an object":     []any{},
	} {
		t.Run("detail "+name, func(t *testing.T) {
			osv := &osvStandIn{
				records: map[string][]any{"example.com/lib@v1.0.0": {map[string]any{"id": "GHSA-d"}}},
				details: map[string]any{"GHSA-d": detail},
			}
			if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err == nil || fix != nil {
				t.Fatalf("a detail that is not the requested record must fail closed: %v, %v", fix, err)
			}
		})
	}
}

func TestFixFailsClosedOnAMalformedOrUnreachableAdvisorySource(t *testing.T) {
	bodies := map[string]string{
		"not json":             "not json",
		"array body":           "[]",
		"null body":            "null",
		"vulns not array":      `{"vulns":"x"}`,
		"vuln not object":      `{"vulns":["x"]}`,
		"vuln without id":      `{"vulns":[{"affected":[]}]}`,
		"affected not array":   `{"vulns":[{"id":"A","affected":{}}]}`,
		"package not object":   `{"vulns":[{"id":"A","affected":[{"package":"x"}]}]}`,
		"name not string":      `{"vulns":[{"id":"A","affected":[{"package":{"name":5,"ecosystem":"Go"}}]}]}`,
		"ranges not array":     `{"vulns":[{"id":"A","affected":[{"package":{"name":"n","ecosystem":"Go"},"ranges":{}}]}]}`,
		"event not string":     `{"vulns":[{"id":"A","affected":[{"package":{"name":"n","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":0}]}]}]}]}`,
		"withdrawn not string": `{"vulns":[{"id":"A","withdrawn":true,"affected":[]}]}`,
		"token not string":     `{"vulns":[],"next_page_token":5}`,
	}
	for name, body := range bodies {
		t.Run(name, func(t *testing.T) {
			if fix, err := judge(t, &osvStandIn{raw: body}, "v1.0.0", "v1.0.1"); err == nil || fix != nil {
				t.Fatalf("expected a closed failure, got %v, %v", fix, err)
			}
		})
	}
	t.Run("page limit", func(t *testing.T) {
		if fix, err := judge(t, &osvStandIn{endless: true}, "v1.0.0", "v1.0.1"); err == nil || !strings.Contains(err.Error(), "pages") || fix != nil {
			t.Fatalf("a source that never ends its pages must fail closed: %v, %v", fix, err)
		}
	})
	t.Run("source down", func(t *testing.T) {
		if fix, err := judge(t, &osvStandIn{status: http.StatusInternalServerError}, "v1.0.0", "v1.0.1"); err == nil || fix != nil {
			t.Fatalf("an unavailable source must fail closed: %v, %v", fix, err)
		}
	})
}

func TestFixRefusesVersionsThatAreNotSemanticVersions(t *testing.T) {
	osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.1")}}}
	if fix, err := judge(t, osv, "v1.0.0", "latest"); err != nil || fix != nil {
		t.Fatalf("a candidate that does not parse cannot be ordered: %v, %v", fix, err)
	}
	if fix, err := judge(t, osv, "release-1", "v1.0.1"); err != nil || fix != nil {
		t.Fatalf("a replaced version that does not parse cannot be ordered: %v, %v", fix, err)
	}
}

func TestFixHandlesPseudoVersionsAndIncompatibleSuffixes(t *testing.T) {
	osv := &osvStandIn{records: map[string][]any{
		"example.com/lib@v0.0.0-20200101000000-aaaaaaaaaaaa": {fixesTo("GHSA-p", "0.0.0-20210101000000-bbbbbbbbbbbb")},
	}}
	if fix, err := judge(t, osv, "v0.0.0-20200101000000-aaaaaaaaaaaa", "v0.0.0-20210101000000-bbbbbbbbbbbb"); err != nil || fix == nil {
		t.Fatalf("pseudo-versions order as pre-releases: %v, %v", fix, err)
	}
	osv = &osvStandIn{records: map[string][]any{"example.com/lib@v2.0.0+incompatible": {fixesTo("GHSA-i", "2.1.0")}}}
	if fix, err := judge(t, osv, "v2.0.0+incompatible", "v2.1.0+incompatible"); err != nil || fix == nil {
		t.Fatalf("+incompatible is ignored for ordering: %v, %v", fix, err)
	}
}

func TestFixIgnoresAndSkipsEvidenceThatIsNotAboutThisPackageOrRangeType(t *testing.T) {
	good := entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", "1.0.1")))
	cases := map[string]map[string]any{
		"package-less entry":      advisory("GHSA-a", good, map[string]any{"ranges": []any{gitRange()}}),
		"other package GIT entry": advisory("GHSA-a", good, entryFor("example.com/other", gitRange())),
		"GIT range beside SEMVER": advisory("GHSA-a", entryFor("example.com/lib", gitRange(), semverRange(ev("introduced", "0"), ev("fixed", "1.0.1")))),
		"GIT-only entry that omits the replaced version": advisory("GHSA-a", good, map[string]any{
			"package": libPackage(), "ranges": []any{gitRange()}, "versions": []string{"0.9.0"},
		}),
	}
	for name, record := range cases {
		t.Run(name, func(t *testing.T) {
			osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {record}}}
			fix, err := judge(t, osv, "v1.0.0", "v1.0.1")
			if err != nil || fix == nil || fix.fixedIn["GHSA-a"] != "1.0.1" {
				t.Fatalf("explicit fixed-release evidence must stand, got %v, %v", fix, err)
			}
		})
	}
}

func TestFixKeepsTheWindowForGitOnlyEvidenceBesideAnotherProvenFix(t *testing.T) {
	proven := fixesTo("GHSA-proven", "1.0.1")
	cases := map[string]map[string]any{
		"GIT-only, no versions list": advisory("GHSA-git", entryFor("example.com/lib", gitRange())),
		"GIT-only listing the replaced version": advisory("GHSA-list", map[string]any{
			"package": libPackage(), "ranges": []any{gitRange()}, "versions": []string{"1.0.0"},
		}),
	}
	for name, git := range cases {
		t.Run(name, func(t *testing.T) {
			osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {proven, git}}}
			if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
				t.Fatalf("evidence only a commit range can settle leaves the advisory unresolved: %v, %v", fix, err)
			}
		})
	}
}

func TestFixComparesListedVersionsAsSemanticVersions(t *testing.T) {
	listed := func(versions ...string) map[string]any {
		return advisory("GHSA-l", entryFor("example.com/lib", semverRange(ev("introduced", "0"), ev("fixed", "1.0.1"))),
			map[string]any{"package": libPackage(), "versions": versions})
	}
	t.Run("build metadata does not hide an affected candidate", func(t *testing.T) {
		osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {listed("1.0.1+build.5")}}}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
			t.Fatalf("a candidate the list names under other build metadata is affected: %v, %v", fix, err)
		}
	})
	t.Run("build metadata still finds the replaced version", func(t *testing.T) {
		record := advisory("GHSA-l", map[string]any{"package": libPackage(), "versions": []string{"1.0.0+build.5"}})
		osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {record}}}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
			t.Fatalf("a list naming the replaced version gives no fix evidence: %v, %v", fix, err)
		}
	})
	t.Run("unparseable value", func(t *testing.T) {
		osv := &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {listed("nightly")}}}
		if fix, err := judge(t, osv, "v1.0.0", "v1.0.1"); err != nil || fix != nil {
			t.Fatalf("a listed value that is not semver leaves the advisory unresolved: %v, %v", fix, err)
		}
	})
}
