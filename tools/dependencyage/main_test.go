package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain clears the CI variables the gate uses to find a base, so a test
// run inside CI discovers nothing it was not given.
func TestMain(m *testing.M) {
	for _, name := range []string{"GITHUB_BASE_REF", "GITHUB_EVENT_PATH", "BASE_SHA", "EZCLASSIFY_DEPENDENCY_AGE_BASE_REF"} {
		os.Unsetenv(name)
	}
	os.Exit(m.Run())
}

// registryStandIn plays both the module proxy and the module index. The proxy
// side serves .info answers for the request paths in info, each carrying the
// given commit time. The index side serves firstSeen as index entries ordered
// by timestamp, honoring since and limit, and adds an unrelated entry one hour
// in the future so a scan can see that the index has caught up. Every request
// path is recorded.
type registryStandIn struct {
	mu        sync.Mutex
	info      map[string]string
	firstSeen map[string]time.Time
	// lagging, when positive, is how many index requests are answered as if
	// the index had not yet caught up with the present.
	lagging int
	// busy, when positive, is how many index requests are refused with 429.
	busy     int
	requests []string
}

func (p *registryStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requests = append(p.requests, r.URL.Path)
	if r.URL.Path == "/index" && p.busy > 0 {
		p.busy--
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	if r.URL.Path == "/index" {
		p.serveIndex(w, r)
		return
	}
	if strings.Contains(r.URL.Path, "broken") {
		http.Error(w, "boom", http.StatusInternalServerError)
		return
	}
	commit, ok := p.info[r.URL.Path]
	if !ok {
		http.NotFound(w, r)
		return
	}
	version := strings.TrimSuffix(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], ".info")
	_ = json.NewEncoder(w).Encode(map[string]string{"Version": version, "Time": commit})
}

func (p *registryStandIn) serveIndex(w http.ResponseWriter, r *http.Request) {
	since, err := time.Parse(time.RFC3339Nano, r.URL.Query().Get("since"))
	if err != nil {
		http.Error(w, "bad since", http.StatusBadRequest)
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	entries := make([]indexEntry, 0, len(p.firstSeen)+1)
	for key, at := range p.firstSeen {
		path, version, _ := strings.Cut(key, "@")
		entries = append(entries, indexEntry{Path: path, Version: version, Timestamp: at})
	}
	if p.lagging > 0 {
		p.lagging--
	} else {
		entries = append(entries, indexEntry{Path: "example.com/unrelated", Version: "v9.9.9", Timestamp: time.Now().Add(time.Hour)})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Timestamp.Before(entries[j].Timestamp) })
	encoder := json.NewEncoder(w)
	written := 0
	for _, e := range entries {
		if e.Timestamp.Before(since) || written == limit {
			continue
		}
		_ = encoder.Encode(e)
		written++
	}
}

func daysAgo(days float64) time.Time {
	return time.Now().Add(-time.Duration(days * float64(day))).UTC()
}

func ago(days float64) string { return daysAgo(days).Format(time.RFC3339) }

// runGate writes each go.sum body to its own file, points the gate at the
// stand-in for both the proxy and the index, and returns the error plus both
// output streams.
func runGate(t *testing.T, registry *registryStandIn, gosums ...string) (error, string, string) {
	t.Helper()
	server := httptest.NewServer(registry)
	t.Cleanup(server.Close)
	args := []string{"-proxy", server.URL, "-index", server.URL + "/index"}
	for _, body := range gosums {
		path := filepath.Join(t.TempDir(), "go.sum")
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-gosum", path)
	}
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return err, out.String(), errOut.String()
}

func TestGateRefusesModuleFirstCachedInsideWindowAndSaysWhenItClears(t *testing.T) {
	firstSeen := daysAgo(2).Truncate(time.Second)
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/fresh/@v/v1.0.0.info": firstSeen.Format(time.RFC3339)},
		firstSeen: map[string]time.Time{"example.com/fresh@v1.0.0": firstSeen},
	}
	err, _, errOut := runGate(t, registry, "example.com/fresh v1.0.0 h1:aaa=\nexample.com/fresh v1.0.0/go.mod h1:bbb=\n")
	if err == nil {
		t.Fatal("a module first cached two days ago must fail a seven day window")
	}
	want := "example.com/fresh@v1.0.0 first seen " + firstSeen.Format(time.RFC3339) + ", clears " + firstSeen.Add(7*day).Format(time.RFC3339)
	if !strings.Contains(errOut, want) {
		t.Fatalf("missing offender line %q in:\n%s", want, errOut)
	}
}

// A version can carry an old commit time and still be new to the proxy: the
// tagger sets the commit date. Age must come from the index, not .info Time.
func TestGateRefusesBackdatedCommitFirstCachedInsideWindow(t *testing.T) {
	firstSeen := daysAgo(1).Truncate(time.Second)
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/backdated/@v/v1.2.3.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/backdated@v1.2.3": firstSeen},
	}
	err, _, errOut := runGate(t, registry, "example.com/backdated v1.2.3 h1:aaa=\n")
	if err == nil {
		t.Fatal("a version first cached yesterday must fail even when its commit time is 400 days old")
	}
	if !strings.Contains(errOut, "example.com/backdated@v1.2.3 first seen "+firstSeen.Format(time.RFC3339)) {
		t.Fatalf("offender line must report the first-cache time, got:\n%s", errOut)
	}
}

func TestGatePassesModuleFirstCachedBeforeWindow(t *testing.T) {
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/old/@v/v1.0.0.info": ago(30)},
		firstSeen: map[string]time.Time{"example.com/old@v1.0.0": daysAgo(30)},
	}
	err, out, errOut := runGate(t, registry, "example.com/old v1.0.0 h1:aaa=\n")
	if err != nil {
		t.Fatalf("a module first cached thirty days ago must pass: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "passed") {
		t.Fatalf("expected a pass line, got %q", out)
	}
}

func TestGateChecksEveryGoSumItIsGiven(t *testing.T) {
	registry := &registryStandIn{
		info: map[string]string{
			"/example.com/fresh/@v/v1.0.0.info": ago(400),
			"/example.com/old/@v/v1.0.0.info":   ago(400),
		},
		firstSeen: map[string]time.Time{"example.com/fresh@v1.0.0": daysAgo(1)},
	}
	err, _, errOut := runGate(t, registry, "example.com/fresh v1.0.0 h1:aaa=\n", "example.com/old v1.0.0 h1:bbb=\n")
	if err == nil || !strings.Contains(errOut, "example.com/fresh@v1.0.0 first seen") {
		t.Fatalf("a fresh module in the first of two go.sum files must fail the gate, got err=%v\n%s", err, errOut)
	}
}

func TestDefaultGoSumSetIsEveryGoSumOutsideVendorAndTestdata(t *testing.T) {
	root := t.TempDir()
	for _, path := range []string{"go.sum", "tools/codegen/go.sum", "tools/sbom/go.sum", "vendor/example.com/x/go.sum", "internal/testdata/go.sum", ".cache/go.sum"} {
		full := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := findGoSums(root)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{filepath.Join(root, "go.sum"), filepath.Join(root, "tools/codegen/go.sum"), filepath.Join(root, "tools/sbom/go.sum")}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("go.sum set = %v, want %v", got, want)
	}
	if _, err := findGoSums(t.TempDir()); err == nil {
		t.Fatal("a tree with no go.sum must fail rather than check nothing")
	}
}

func TestGateExemptsFirstPartyModulesWithoutAsking(t *testing.T) {
	registry := &registryStandIn{}
	err, _, errOut := runGate(t, registry, "github.com/ezclassify/sdk-go v1.0.0 h1:aaa=\n")
	if err != nil {
		t.Fatalf("first-party module must be exempt: %v\n%s", err, errOut)
	}
	if len(registry.requests) != 0 {
		t.Fatalf("first-party module must not be looked up, got %v", registry.requests)
	}
}

func TestGateWaitsForALaggingIndexToCatchUp(t *testing.T) {
	defer func(pause time.Duration) { indexRetryPause = pause }(indexRetryPause)
	indexRetryPause = time.Millisecond
	// Four segments each see the lag once before the index catches up.
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/old/@v/v1.0.0.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/old@v1.0.0": daysAgo(30)},
		lagging:   concurrency,
	}
	err, _, errOut := runGate(t, registry, "example.com/old v1.0.0 h1:aaa=\n")
	if err != nil {
		t.Fatalf("the gate must pass once the index catches up: %v\n%s", err, errOut)
	}
	if registry.lagging != 0 {
		t.Fatalf("the gate passed without waiting for the index (%d lagging answers unused)", registry.lagging)
	}
}

func TestGateRetriesARateLimitedIndex(t *testing.T) {
	defer func(pause time.Duration) { indexRetryPause = pause }(indexRetryPause)
	indexRetryPause = time.Millisecond
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/fresh/@v/v1.0.0.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/fresh@v1.0.0": daysAgo(1)},
		busy:      3 * concurrency,
	}
	err, _, errOut := runGate(t, registry, "example.com/fresh v1.0.0 h1:aaa=\n")
	if err == nil || !strings.Contains(errOut, "example.com/fresh@v1.0.0 first seen") {
		t.Fatalf("the gate must read through 429 answers and still find the fresh version, got err=%v\n%s", err, errOut)
	}
	if registry.busy != 0 {
		t.Fatalf("%d refusals were never hit", registry.busy)
	}
}

func TestIndexScanFailsClosedWhenTheIndexKeepsRefusing(t *testing.T) {
	defer func(pause time.Duration) { indexRetryPause = pause }(indexRetryPause)
	indexRetryPause = time.Millisecond
	server := httptest.NewServer(&registryStandIn{busy: 1 << 30})
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	now := time.Now()
	want := map[module]bool{{Path: "example.com/old", Version: "v1.0.0"}: true}
	if _, err := scanIndex(ctx, server.Client(), server.URL+"/index", now.Add(-7*day), now, want); err == nil || !strings.Contains(err.Error(), "429") {
		t.Fatalf("an index that keeps answering 429 must fail the scan, got %v", err)
	}
}

func TestIndexScanFailsClosedWhenTheIndexNeverCatchesUp(t *testing.T) {
	defer func(pause time.Duration) { indexRetryPause = pause }(indexRetryPause)
	indexRetryPause = time.Millisecond
	server := httptest.NewServer(&registryStandIn{lagging: 1 << 30})
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	now := time.Now()
	want := map[module]bool{{Path: "example.com/old", Version: "v1.0.0"}: true}
	if _, err := scanIndex(ctx, server.Client(), server.URL+"/index", now.Add(-7*day), now, want); err == nil {
		t.Fatal("an index that never reaches the end of the span must fail the scan")
	}
}

func TestGateFailsClosedWhenItCannotConfirmAnAge(t *testing.T) {
	cases := map[string]string{
		"server error":     "example.com/broken v1.0.0 h1:aaa=\n",
		"unknown module":   "example.com/missing v1.0.0 h1:aaa=\n",
		"unreadable index": "example.com/old v1.0.0 h1:aaa=\n",
	}
	for name, gosum := range cases {
		t.Run(name, func(t *testing.T) {
			registry := &registryStandIn{info: map[string]string{"/example.com/old/@v/v1.0.0.info": ago(400)}}
			server := httptest.NewServer(registry)
			t.Cleanup(server.Close)
			index := server.URL + "/index"
			if name == "unreadable index" {
				broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					_, _ = w.Write([]byte("not json\n"))
				}))
				t.Cleanup(broken.Close)
				index = broken.URL
			}
			path := filepath.Join(t.TempDir(), "go.sum")
			_ = os.WriteFile(path, []byte(gosum), 0o600)
			var out, errOut bytes.Buffer
			err := run([]string{"-gosum", path, "-proxy", server.URL, "-index", index}, &out, &errOut)
			if err == nil || !strings.Contains(errOut.String(), "fails closed") {
				t.Fatalf("expected a closed failure, got err=%v\n%s", err, errOut.String())
			}
		})
	}
	t.Run("unreachable proxy and index", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "go.sum")
		_ = os.WriteFile(path, []byte("example.com/old v1.0.0 h1:aaa=\n"), 0o600)
		var out, errOut bytes.Buffer
		// Port 1 refuses connections.
		if run([]string{"-gosum", path, "-proxy", "http://127.0.0.1:1", "-index", "http://127.0.0.1:1/index"}, &out, &errOut) == nil {
			t.Fatal("an unreachable proxy must fail the gate")
		}
	})
}

func TestGateFailsOnUnreadableGoSum(t *testing.T) {
	var out, errOut bytes.Buffer
	if run([]string{"-gosum", filepath.Join(t.TempDir(), "absent")}, &out, &errOut) == nil {
		t.Fatal("a missing go.sum must fail the gate")
	}
}

func TestProxyRequestsUseTheModuleProxyCaseEncoding(t *testing.T) {
	registry := &registryStandIn{info: map[string]string{"/github.com/!rave!no!x/go-jsoncommentstrip/@v/v1.0.0.info": ago(400)}}
	err, _, errOut := runGate(t, registry, "github.com/RaveNoX/go-jsoncommentstrip v1.0.0/go.mod h1:aaa=\n")
	if err != nil {
		t.Fatalf("encoded path must resolve: %v\n%s", err, errOut)
	}
}

// advisoryStandIn plays OSV. advisories maps "<module>@<version>" to the
// vulnerabilities it answers for that version; every query is recorded.
type advisoryStandIn struct {
	mu         sync.Mutex
	advisories map[string][]map[string]any
	status     int
	body       string
	queries    []string
}

func (a *advisoryStandIn) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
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
	a.queries = append(a.queries, key)
	if a.status != 0 {
		http.Error(w, "down", a.status)
		return
	}
	if a.body != "" {
		_, _ = w.Write([]byte(a.body))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"vulns": a.advisories[key]})
}

// gitRepo is a throwaway repository whose main branch holds baseSum as go.sum
// and whose checked-out branch holds headSum, so the gate has a merge base to
// read. It returns the go.sum path.
func gitRepo(t *testing.T, baseSum, headSum string) string {
	t.Helper()
	dir := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	path := filepath.Join(dir, "go.sum")
	run("init", "-q", "-b", "main")
	if baseSum != "" {
		if err := os.WriteFile(path, []byte(baseSum), 0o600); err != nil {
			t.Fatal(err)
		}
		run("add", "go.sum")
	}
	run("commit", "-q", "--allow-empty", "-m", "base")
	run("checkout", "-q", "-b", "work")
	if err := os.WriteFile(path, []byte(headSum), 0o600); err != nil {
		t.Fatal(err)
	}
	run("add", "go.sum")
	run("commit", "-q", "-m", "head")
	return path
}

// runGateWithBase runs the gate on one go.sum against the stand-ins, with the
// base ref and advisory source.
func runGateWithBase(t *testing.T, registry *registryStandIn, advisories *advisoryStandIn, path, baseRef string) (error, string, string) {
	t.Helper()
	server := httptest.NewServer(registry)
	t.Cleanup(server.Close)
	osv := httptest.NewServer(advisories)
	t.Cleanup(osv.Close)
	args := []string{"-proxy", server.URL, "-index", server.URL + "/index", "-gosum", path, "-advisory-api", osv.URL}
	if baseRef != "" {
		args = append(args, "-base-ref", baseRef)
	}
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return err, out.String(), errOut.String()
}

const (
	oldSum = "example.com/lib v1.0.0 h1:old=\nexample.com/lib v1.0.0/go.mod h1:oldmod=\n"
	newSum = "example.com/lib v1.0.1 h1:new=\nexample.com/lib v1.0.1/go.mod h1:newmod=\n"
)

// youngLib is a stand-in where example.com/lib v1.0.1 first reached the proxy
// two days ago.
func youngLib() *registryStandIn {
	return &registryStandIn{
		info:      map[string]string{"/example.com/lib/@v/v1.0.1.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/lib@v1.0.1": daysAgo(2)},
	}
}

func vuln(id string) map[string]any { return map[string]any{"id": id} }

func TestGateAdmitsYoungVersionThatFixesAnAdvisoryOnTheReplacedVersion(t *testing.T) {
	path := gitRepo(t, oldSum, newSum)
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{"example.com/lib@v1.0.0": {vuln("GO-2026-0001"), vuln("GHSA-aaaa")}}}
	err, out, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
	if err != nil {
		t.Fatalf("a young version that clears advisories must pass: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "security fix: example.com/lib@v1.0.1 replaces v1.0.0 and clears GHSA-aaaa, GO-2026-0001") {
		t.Fatalf("missing the fix line in:\n%s", out)
	}
	if !strings.Contains(out, "1 security fix(es) and 0 module version(s)") {
		t.Fatalf("the pass line must count the fix:\n%s", out)
	}
}

func TestGateRefusesYoungVersionWhenTheReplacedVersionHadNoAdvisory(t *testing.T) {
	path := gitRepo(t, oldSum, newSum)
	err, _, errOut := runGateWithBase(t, youngLib(), &advisoryStandIn{}, path, "main")
	if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
		t.Fatalf("an upgrade with nothing to fix must stay refused, got err=%v\n%s", err, errOut)
	}
}

func TestGateRefusesYoungVersionStillAffectedByAnAdvisory(t *testing.T) {
	path := gitRepo(t, oldSum, newSum)
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{
		"example.com/lib@v1.0.0": {vuln("GO-2026-0001")},
		"example.com/lib@v1.0.1": {vuln("GO-2026-0002")},
	}}
	err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
	if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
		t.Fatalf("a version that still has an advisory must stay refused, got err=%v\n%s", err, errOut)
	}
}

func TestGateIgnoresWithdrawnAdvisories(t *testing.T) {
	path := gitRepo(t, oldSum, newSum)
	withdrawn := map[string]any{"id": "GHSA-gone", "withdrawn": "2026-01-01T00:00:00Z"}
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{"example.com/lib@v1.0.0": {withdrawn}}}
	err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
	if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
		t.Fatalf("a withdrawn advisory must not make a fix, got err=%v\n%s", err, errOut)
	}
}

func TestGateRefusesNewModuleWithNoBaseEntry(t *testing.T) {
	path := gitRepo(t, "example.com/other v1.0.0 h1:x=\n", newSum)
	osv := &advisoryStandIn{}
	err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
	if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
		t.Fatalf("a module the base does not hold must stay refused, got err=%v\n%s", err, errOut)
	}
	if len(osv.queries) != 0 {
		t.Fatalf("a module with no replaced version needs no advisory query, got %v", osv.queries)
	}
}

func TestGateRefusesWhenTheBaseCannotBeRead(t *testing.T) {
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{"example.com/lib@v1.0.0": {vuln("GO-2026-0001")}}}
	for name, baseRef := range map[string]string{"no base ref": "", "unknown base ref": "no-such-ref"} {
		t.Run(name, func(t *testing.T) {
			path := gitRepo(t, oldSum, newSum)
			err, _, errOut := runGateWithBase(t, youngLib(), osv, path, baseRef)
			if err == nil || !strings.Contains(errOut, "cannot be admitted") || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
				t.Fatalf("an unreadable base must refuse the young version, got err=%v\n%s", err, errOut)
			}
		})
	}
	t.Run("go.sum absent at the base", func(t *testing.T) {
		path := gitRepo(t, "", newSum)
		err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
		if err == nil || !strings.Contains(errOut, "cannot be admitted") {
			t.Fatalf("a go.sum the base does not have must refuse, got err=%v\n%s", err, errOut)
		}
	})
}

func TestGateFailsClosedWhenTheAdvisorySourceCannotConfirmAFix(t *testing.T) {
	cases := map[string]*advisoryStandIn{
		"source down":    {status: http.StatusInternalServerError},
		"malformed":      {body: "not json"},
		"null answer":    {body: "null"},
		"advisory no id": {body: `{"vulns":[{"summary":"x"}]}`},
	}
	for name, osv := range cases {
		t.Run(name, func(t *testing.T) {
			path := gitRepo(t, oldSum, newSum)
			err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
			if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1: the advisory source could not confirm a security fix") {
				t.Fatalf("expected a closed failure naming the module, got err=%v\n%s", err, errOut)
			}
		})
	}
}

// shallowClone clones origin (a gitRepo directory) to a depth-1 checkout of its
// work branch, the shape of a CI checkout, and returns the clone's go.sum.
func shallowClone(t *testing.T, originSum string) string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	cmd := exec.Command("git", "clone", "-q", "--depth=1", "--branch", "work", "file://"+filepath.Dir(originSum), clone)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return filepath.Join(clone, "go.sum")
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func TestGateDiscoversThePullRequestBaseFromGithubBaseRef(t *testing.T) {
	origin := gitRepo(t, oldSum, newSum)
	clone := shallowClone(t, origin)
	t.Setenv("GITHUB_BASE_REF", "main")
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{"example.com/lib@v1.0.0": {vuln("GO-2026-0001")}}}
	err, out, errOut := runGateWithBase(t, youngLib(), osv, clone, "")
	if err != nil || !strings.Contains(out, "security fix: example.com/lib@v1.0.1 replaces v1.0.0") {
		t.Fatalf("a fix must be admitted against the fetched target branch: %v\n%s\n%s", err, out, errOut)
	}
}

func TestGateDiscoversThePushBaseFromTheEventFile(t *testing.T) {
	origin := gitRepo(t, oldSum, newSum)
	before := gitOut(t, filepath.Dir(origin), "rev-parse", "main")
	clone := shallowClone(t, origin)
	osv := &advisoryStandIn{advisories: map[string][]map[string]any{"example.com/lib@v1.0.0": {vuln("GO-2026-0001")}}}
	event := func(sha string) {
		file := filepath.Join(t.TempDir(), "event.json")
		if err := os.WriteFile(file, []byte(`{"before":"`+sha+`"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("GITHUB_EVENT_PATH", file)
	}
	event(before)
	if err, out, errOut := runGateWithBase(t, youngLib(), osv, clone, ""); err != nil || !strings.Contains(out, "security fix:") {
		t.Fatalf("a fix must be admitted against the pushed-from commit: %v\n%s\n%s", err, out, errOut)
	}
	for name, sha := range map[string]string{"zero sha": strings.Repeat("0", 40), "malformed": "not-a-sha", "unfetchable": strings.Repeat("a", 40)} {
		t.Run(name, func(t *testing.T) {
			event(sha)
			err, _, errOut := runGateWithBase(t, youngLib(), osv, clone, "")
			if err == nil || !strings.Contains(errOut, "the base could not be read") {
				t.Fatalf("an unusable before commit must leave no base, got err=%v\n%s", err, errOut)
			}
		})
	}
}

func TestGateRefusesWhenTheBaseBranchCannotBeFetched(t *testing.T) {
	clone := shallowClone(t, gitRepo(t, oldSum, newSum))
	t.Setenv("GITHUB_BASE_REF", "no-such-branch")
	err, _, errOut := runGateWithBase(t, youngLib(), &advisoryStandIn{}, clone, "")
	if err == nil || !strings.Contains(errOut, "the base could not be read") {
		t.Fatalf("a failed fetch must leave no base, got err=%v\n%s", err, errOut)
	}
}

func TestGateAdmitsYoungVersionAlreadyInTheBaseUnchangedWithoutAskingForAdvisories(t *testing.T) {
	path := gitRepo(t, newSum, newSum+"example.com/other v1.0.0 h1:o=\n")
	osv := &advisoryStandIn{}
	registry := youngLib()
	registry.info["/example.com/other/@v/v1.0.0.info"] = ago(400)
	err, out, errOut := runGateWithBase(t, registry, osv, path, "main")
	if err != nil {
		t.Fatalf("a young version the base already holds must pass: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "0 security fix(es) and 1 module version(s)") {
		t.Fatalf("the pass line must count the unchanged version:\n%s", out)
	}
	if len(osv.queries) != 0 {
		t.Fatalf("an unchanged version needs no advisory query, got %v", osv.queries)
	}
}

func TestGateRefusesYoungVersionWhoseHashDiffersFromTheBase(t *testing.T) {
	path := gitRepo(t, "example.com/lib v1.0.1 h1:other=\nexample.com/lib v1.0.1/go.mod h1:newmod=\n", newSum)
	osv := &advisoryStandIn{}
	err, _, errOut := runGateWithBase(t, youngLib(), osv, path, "main")
	if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1 first seen") {
		t.Fatalf("the same version with a different hash must stay refused, got err=%v\n%s", err, errOut)
	}
	if len(osv.queries) != 0 {
		t.Fatalf("nothing was replaced, so no advisory query is due, got %v", osv.queries)
	}
}

func TestGateAsksAdvisorySourceOnlyAboutVersionsInsideTheWindow(t *testing.T) {
	path := gitRepo(t, oldSum, "example.com/lib v1.0.1 h1:new=\n")
	registry := &registryStandIn{
		info:      map[string]string{"/example.com/lib/@v/v1.0.1.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/lib@v1.0.1": daysAgo(30)},
	}
	osv := &advisoryStandIn{}
	if err, _, errOut := runGateWithBase(t, registry, osv, path, "main"); err != nil {
		t.Fatalf("an old version passes: %v\n%s", err, errOut)
	}
	if len(osv.queries) != 0 {
		t.Fatalf("no module is inside the window, so OSV must not be asked, got %v", osv.queries)
	}
}
