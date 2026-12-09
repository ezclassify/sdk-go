package main

import (
	"bytes"
	"context"
	"errors"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	oldSum = "example.com/lib v1.0.0 h1:old=\nexample.com/lib v1.0.0/go.mod h1:oldmod=\n"
	newSum = "example.com/lib v1.0.1 h1:new=\nexample.com/lib v1.0.1/go.mod h1:newmod=\n"
)

func moduleFiles(name, sums string) map[string]string {
	return map[string]string{"go.mod": "module " + name + "\n\ngo 1.26\n", "go.sum": sums}
}

// makeRepo is a throwaway repository: base holds the files of main, head the
// files the checked-out work branch changes or adds. It returns its directory.
func makeRepo(t *testing.T, base, head map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	write := func(files map[string]string) {
		for name, text := range files {
			full := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	git("init", "-q", "-b", "main")
	write(base)
	git("add", "-A")
	git("commit", "-q", "--allow-empty", "-m", "base")
	git("checkout", "-q", "-b", "work")
	write(head)
	git("add", "-A")
	git("commit", "-q", "-m", "head")
	return dir
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output()
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

func sel(path, version string) selectedModule { return selectedModule{Path: path, Version: version} }

// buildLists is what the fake "go list -m" answers for one module root.
type buildLists struct {
	base, cand []selectedModule
	baseErr    error
}

// exportLog records what the gate exported as the base.
type exportLog struct {
	mu         sync.Mutex
	sums       []string
	workspaces []bool
}

// fakeBuildLists replaces the module lister. It tells roots apart by the
// module line of the go.mod in the directory it is asked about, and the base
// from the candidate by the gate's temporary export directory.
func fakeBuildLists(t *testing.T, lists map[string]buildLists) *exportLog {
	t.Helper()
	log := &exportLog{}
	previous := listModules
	t.Cleanup(func() { listModules = previous })
	moduleLine := regexp.MustCompile(`(?m)^module (\S+)`)
	listModules = func(_ context.Context, dir string, workspace bool) ([]selectedModule, error) {
		mod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err != nil {
			return nil, err
		}
		name := moduleLine.FindSubmatch(mod)[1]
		l := lists[string(name)]
		if strings.HasPrefix(filepath.Base(dir), "dependencyage-base-") {
			sum, _ := os.ReadFile(filepath.Join(dir, "go.sum"))
			log.mu.Lock()
			log.sums = append(log.sums, string(sum))
			log.workspaces = append(log.workspaces, workspace)
			log.mu.Unlock()
			return l.base, l.baseErr
		}
		return l.cand, nil
	}
	return log
}

// resolutionChange and resolutionErr adjust the module resolution settings the
// gate reads in a test; they are cleared after each test.
var (
	resolutionChange func(*resolution)
	resolutionErr    error
)

func withResolution(t *testing.T, change func(*resolution)) {
	t.Helper()
	resolutionChange = change
	t.Cleanup(func() { resolutionChange, resolutionErr = nil, nil })
}

func runGateRoots(t *testing.T, registry *registryStandIn, osv *osvStandIn, baseRef string, gosums ...string) (error, string, string) {
	t.Helper()
	server := httptest.NewServer(registry)
	t.Cleanup(server.Close)
	osvServer := httptest.NewServer(osv)
	t.Cleanup(osvServer.Close)
	previous := readResolution
	t.Cleanup(func() { readResolution = previous })
	readResolution = func(context.Context, string) (resolution, error) {
		r := resolution{proxy: server.URL + ",direct", sumDB: "sum.golang.org"}
		if resolutionChange != nil {
			resolutionChange(&r)
		}
		return r, resolutionErr
	}
	args := []string{"-proxy", server.URL, "-index", server.URL + "/index", "-advisory-api", osvServer.URL}
	for _, path := range gosums {
		args = append(args, "-gosum", path)
	}
	if baseRef != "" {
		args = append(args, "-base-ref", baseRef)
	}
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return err, out.String(), errOut.String()
}

// youngLib has example.com/lib v1.0.1 first cached two days ago.
func youngLib() *registryStandIn {
	return &registryStandIn{
		info:      map[string]string{"/example.com/lib/@v/v1.0.1.info": ago(400)},
		firstSeen: map[string]time.Time{"example.com/lib@v1.0.1": daysAgo(2)},
	}
}

func libFix() *osvStandIn {
	return &osvStandIn{records: map[string][]any{"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.1")}}}
}

func upgrade() map[string]buildLists {
	return map[string]buildLists{"example.com/app": {
		base: []selectedModule{sel("example.com/lib", "v1.0.0")},
		cand: []selectedModule{sel("example.com/lib", "v1.0.1")},
	}}
}

func refusedLine(errOut string) bool {
	return strings.Contains(errOut, "example.com/lib@v1.0.1 first seen")
}

func TestGateAdmitsASecurityFixAgainstTheBaseBuildList(t *testing.T) {
	dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
	log := fakeBuildLists(t, upgrade())
	err, out, errOut := runGateRoots(t, youngLib(), libFix(), "main", filepath.Join(dir, "go.sum"))
	if err != nil {
		t.Fatalf("a fix proven by the base build list must pass: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "security fix: example.com/lib@v1.0.1 replaces v1.0.0 and clears GHSA-a (fixed in 1.0.1)") {
		t.Fatalf("missing the fix line in:\n%s", out)
	}
	if !strings.Contains(out, "1 security fix(es) and 0 module version(s)") {
		t.Fatalf("the pass line must count the fix:\n%s", out)
	}
	if len(log.sums) != 1 || log.sums[0] != oldSum || log.workspaces[0] {
		t.Fatalf("the base must be exported as the base commit has it, without a workspace: %q %v", log.sums, log.workspaces)
	}
}

func TestGateTakesNoBaseEvidenceFromGoSumLines(t *testing.T) {
	// The base go.sum lists v1.0.0, but the base build list does not select it.
	dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
	fakeBuildLists(t, map[string]buildLists{"example.com/app": {
		base: []selectedModule{sel("example.com/other", "v1.0.0")},
		cand: []selectedModule{sel("example.com/lib", "v1.0.1")},
	}})
	osv := libFix()
	err, _, errOut := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
	if err == nil || !refusedLine(errOut) {
		t.Fatalf("a go.sum line the build never selected is no base evidence, got err=%v\n%s", err, errOut)
	}
	if len(osv.queries) != 0 {
		t.Fatalf("nothing was replaced, so no advisory query is due, got %v", osv.queries)
	}
}

func TestGateRefusesAFixThatTheAdvisoriesDoNotProve(t *testing.T) {
	cases := map[string]*osvStandIn{
		"no advisory on the replaced version": {},
		"candidate still affected": {records: map[string][]any{
			"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.1")},
			"example.com/lib@v1.0.1": {fixesTo("GHSA-b", "1.0.2")},
		}},
		"withdrawn":                 {records: map[string][]any{"example.com/lib@v1.0.0": {map[string]any{"id": "GHSA-w", "withdrawn": "2026-01-01T00:00:00Z", "affected": []any{}}}}},
		"fixed above the candidate": {records: map[string][]any{"example.com/lib@v1.0.0": {fixesTo("GHSA-a", "1.0.2")}}},
	}
	for name, osv := range cases {
		t.Run(name, func(t *testing.T) {
			dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
			fakeBuildLists(t, upgrade())
			err, _, errOut := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
			if err == nil || !refusedLine(errOut) {
				t.Fatalf("expected the ordinary refusal, got err=%v\n%s", err, errOut)
			}
		})
	}
}

func TestGateFailsClosedWhenTheAdvisorySourceCannotConfirmAFix(t *testing.T) {
	cases := map[string]*osvStandIn{
		"source down": {status: 500},
		"malformed":   {raw: "not json"},
		"bad vulns":   {raw: `{"vulns":{}}`},
	}
	for name, osv := range cases {
		t.Run(name, func(t *testing.T) {
			dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
			fakeBuildLists(t, upgrade())
			err, _, errOut := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
			if err == nil || !strings.Contains(errOut, "example.com/lib@v1.0.1: the advisory source could not confirm a security fix") {
				t.Fatalf("expected a closed failure naming the module, got err=%v\n%s", err, errOut)
			}
		})
	}
}

func TestGateRefusesANewModuleWithNoBaseSelection(t *testing.T) {
	dir := makeRepo(t, moduleFiles("example.com/app", "example.com/other v1.0.0 h1:x=\n"), moduleFiles("example.com/app", newSum))
	fakeBuildLists(t, map[string]buildLists{"example.com/app": {
		base: []selectedModule{sel("example.com/other", "v1.0.0")},
		cand: []selectedModule{sel("example.com/lib", "v1.0.1")},
	}})
	err, _, errOut := runGateRoots(t, youngLib(), libFix(), "main", filepath.Join(dir, "go.sum"))
	if err == nil || !refusedLine(errOut) {
		t.Fatalf("a module the base never selected must stay refused, got err=%v\n%s", err, errOut)
	}
}

func TestGateAdmitsAYoungVersionTheBaseSelectsUnchanged(t *testing.T) {
	dir := makeRepo(t, moduleFiles("example.com/app", newSum), moduleFiles("example.com/app", newSum+"example.com/other v1.0.0 h1:o=\n"))
	fakeBuildLists(t, map[string]buildLists{"example.com/app": {
		base: []selectedModule{sel("example.com/lib", "v1.0.1")},
		cand: []selectedModule{sel("example.com/lib", "v1.0.1"), sel("example.com/other", "v1.0.0")},
	}})
	registry := youngLib()
	registry.info["/example.com/other/@v/v1.0.0.info"] = ago(400)
	osv := &osvStandIn{}
	err, out, errOut := runGateRoots(t, registry, osv, "main", filepath.Join(dir, "go.sum"))
	if err != nil {
		t.Fatalf("a young version the base selects unchanged must pass: %v\n%s", err, errOut)
	}
	if !strings.Contains(out, "0 security fix(es) and 1 module version(s)") || len(osv.queries) != 0 {
		t.Fatalf("the pass line must count it and no advisory query is due:\n%s\n%v", out, osv.queries)
	}
}

func TestGateRefusesTheSameVersionWithDifferentHashes(t *testing.T) {
	dir := makeRepo(t, moduleFiles("example.com/app", "example.com/lib v1.0.1 h1:other=\nexample.com/lib v1.0.1/go.mod h1:newmod=\n"), moduleFiles("example.com/app", newSum))
	fakeBuildLists(t, map[string]buildLists{"example.com/app": {
		base: []selectedModule{sel("example.com/lib", "v1.0.1")},
		cand: []selectedModule{sel("example.com/lib", "v1.0.1")},
	}})
	osv := &osvStandIn{}
	err, _, errOut := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
	if err == nil || !refusedLine(errOut) || len(osv.queries) != 0 {
		t.Fatalf("different bytes under the same version must stay refused: err=%v queries=%v\n%s", err, osv.queries, errOut)
	}
}

func TestGateAdmitsNothingWhenTheBaseCannotBeRead(t *testing.T) {
	head := moduleFiles("example.com/app", newSum)
	cases := map[string]struct {
		base    map[string]string
		baseRef string
		lists   map[string]buildLists
	}{
		"no base ref and no CI event": {moduleFiles("example.com/app", oldSum), "", upgrade()},
		"unknown base ref":            {moduleFiles("example.com/app", oldSum), "no-such-ref", upgrade()},
		"go.sum absent at the base":   {map[string]string{"go.mod": "module example.com/app\n"}, "main", upgrade()},
		"go.mod absent at the base":   {map[string]string{"go.sum": oldSum}, "main", upgrade()},
		"build list cannot be produced": {moduleFiles("example.com/app", oldSum), "main", map[string]buildLists{"example.com/app": {
			baseErr: errors.New("go list failed"),
			cand:    []selectedModule{sel("example.com/lib", "v1.0.1")},
		}}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			dir := makeRepo(t, c.base, head)
			fakeBuildLists(t, c.lists)
			err, _, errOut := runGateRoots(t, youngLib(), libFix(), c.baseRef, filepath.Join(dir, "go.sum"))
			if err == nil || !strings.Contains(errOut, "cannot be admitted") || !refusedLine(errOut) {
				t.Fatalf("an unreadable base must refuse the young version, got err=%v\n%s", err, errOut)
			}
		})
	}
}

func TestGateComparesEachModuleRootOnlyWithItself(t *testing.T) {
	lib := func(version string) []selectedModule { return []selectedModule{sel("example.com/lib", version)} }
	base := map[string]string{}
	head := map[string]string{}
	for path, text := range moduleFiles("example.com/app", oldSum) {
		base[path] = text
	}
	for path, text := range moduleFiles("example.com/x", oldSum+"example.com/other v1.0.0 h1:o=\n") {
		base["tools/x/"+path] = text
	}
	for path, text := range moduleFiles("example.com/app", newSum) {
		head[path] = text
	}
	for path, text := range moduleFiles("example.com/x", newSum) {
		head["tools/x/"+path] = text
	}
	dir := makeRepo(t, base, head)
	gosums := []string{filepath.Join(dir, "go.sum"), filepath.Join(dir, "tools/x/go.sum")}

	t.Run("the other root only gains the module", func(t *testing.T) {
		fakeBuildLists(t, map[string]buildLists{
			"example.com/app": {base: lib("v1.0.0"), cand: lib("v1.0.1")},
			"example.com/x":   {base: []selectedModule{sel("example.com/other", "v1.0.0")}, cand: lib("v1.0.1")},
		})
		err, _, errOut := runGateRoots(t, youngLib(), libFix(), "main", gosums...)
		if err == nil || !refusedLine(errOut) {
			t.Fatalf("another root's upgrade is no evidence for this root, got err=%v\n%s", err, errOut)
		}
	})
	t.Run("both roots upgrade it", func(t *testing.T) {
		fakeBuildLists(t, map[string]buildLists{
			"example.com/app": {base: lib("v1.0.0"), cand: lib("v1.0.1")},
			"example.com/x":   {base: lib("v1.0.0"), cand: lib("v1.0.1")},
		})
		err, out, errOut := runGateRoots(t, youngLib(), libFix(), "main", gosums...)
		if err != nil || !strings.Contains(out, "1 security fix(es)") {
			t.Fatalf("a module every root upgrades from an affected version is admitted: %v\n%s\n%s", err, out, errOut)
		}
	})
}

func TestSelectionJudgesReplacementsAsTheModuleThatIsBuilt(t *testing.T) {
	list := []selectedModule{
		{Path: "example.com/app", Main: true},
		sel("example.com/plain", "v1.0.0"),
		{Path: "example.com/local", Version: "v1.0.0", Replace: &struct{ Path, Version string }{Path: "../local"}},
		{Path: "example.com/swapped", Version: "v1.0.0", Replace: &struct{ Path, Version string }{Path: "example.net/fork", Version: "v1.2.0"}},
		sel("github.com/ezclassify/contracts", "v1.0.0"),
	}
	got := selection(list)
	if len(got) != 2 || !got["example.com/plain"]["v1.0.0"] || !got["example.net/fork"]["v1.2.0"] {
		t.Fatalf("selection = %v", got)
	}
}

func eventFile(t *testing.T, body string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "event.json")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GITHUB_EVENT_PATH", file)
}

// shallowClone clones the work branch of origin at depth 1, the shape of a CI
// checkout, and returns the clone's directory.
func shallowClone(t *testing.T, origin string) string {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	cmd := exec.Command("git", "clone", "-q", "--depth=1", "--branch", "work", "file://"+origin, clone)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, out)
	}
	return clone
}

func TestGateComparesTheEventBaseCommitEvenAfterTheBranchAdvances(t *testing.T) {
	origin := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
	baseSHA := gitOut(t, origin, "rev-parse", "main")
	clone := shallowClone(t, origin)
	// The base branch moves on after the pull request's base was recorded.
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", origin, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("checkout", "-q", "main")
	if err := os.WriteFile(filepath.Join(origin, "go.sum"), []byte("example.com/moved v9.9.9 h1:m=\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("commit", "-q", "-am", "main moved on")
	if gitOut(t, origin, "rev-parse", "main") == baseSHA {
		t.Fatal("the base branch did not advance")
	}

	for name, body := range map[string]string{
		"pull request": `{"pull_request":{"base":{"sha":"` + baseSHA + `"}},"before":"` + strings.Repeat("0", 40) + `"}`,
		"push":         `{"before":"` + baseSHA + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			eventFile(t, body)
			log := fakeBuildLists(t, upgrade())
			err, out, errOut := runGateRoots(t, youngLib(), libFix(), "", filepath.Join(clone, "go.sum"))
			if err != nil || !strings.Contains(out, "security fix:") {
				t.Fatalf("the event's commit must be the base: %v\n%s\n%s", err, out, errOut)
			}
			if len(log.sums) != 1 || log.sums[0] != oldSum {
				t.Fatalf("the exported base must be the event's commit, not the advanced branch: %q", log.sums)
			}
		})
	}
}

func TestGateUsesNoBaseWhenTheEventNamesNoUsableCommit(t *testing.T) {
	clone := shallowClone(t, makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum)))
	for name, body := range map[string]string{
		"zero sha":    `{"before":"` + strings.Repeat("0", 40) + `"}`,
		"malformed":   `{"before":"not-a-sha"}`,
		"unfetchable": `{"before":"` + strings.Repeat("a", 40) + `"}`,
		"not json":    `[`,
		"no commit":   `{}`,
	} {
		t.Run(name, func(t *testing.T) {
			eventFile(t, body)
			fakeBuildLists(t, upgrade())
			err, _, errOut := runGateRoots(t, youngLib(), libFix(), "", filepath.Join(clone, "go.sum"))
			if err == nil || !strings.Contains(errOut, "the base could not be read") || !refusedLine(errOut) {
				t.Fatalf("an unusable event must leave no base, got err=%v\n%s", err, errOut)
			}
		})
	}
	t.Run("no event file", func(t *testing.T) {
		fakeBuildLists(t, upgrade())
		err, _, errOut := runGateRoots(t, youngLib(), libFix(), "", filepath.Join(clone, "go.sum"))
		if err == nil || !strings.Contains(errOut, "the base could not be read") {
			t.Fatalf("no event means no base, got err=%v\n%s", err, errOut)
		}
	})
}

func TestBaseExportCarriesTheWorkspaceFilesOnlyWhenTheBaseHasThem(t *testing.T) {
	with := moduleFiles("example.com/app", oldSum)
	with["go.work"] = "go 1.26\n\nuse .\n"
	with["go.work.sum"] = "\n"
	for name, c := range map[string]struct {
		files     map[string]string
		workspace bool
	}{"workspace": {with, true}, "plain module": {moduleFiles("example.com/app", oldSum), false}} {
		t.Run(name, func(t *testing.T) {
			dir := makeRepo(t, c.files, moduleFiles("example.com/app", newSum))
			exported, workspace, err := exportBase(context.Background(), dir, "main")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(exported)
			if workspace != c.workspace || fileExists(filepath.Join(exported, "go.work")) != c.workspace {
				t.Fatalf("workspace = %v, want %v", workspace, c.workspace)
			}
			if text, _ := os.ReadFile(filepath.Join(exported, "go.sum")); string(text) != oldSum {
				t.Fatalf("the export must hold the base's go.sum, got %q", text)
			}
		})
	}
}

func TestGoListModulesReadsTheBuildListOfARealModule(t *testing.T) {
	list, err := goListModules(context.Background(), "../..", false)
	if err != nil {
		t.Fatalf("go list -m must produce this module's build list: %v", err)
	}
	selected := selection(list)
	if len(selected) == 0 || len(selected["github.com/google/uuid"]) == 0 {
		t.Fatalf("the third-party build list is empty or lacks a known dependency: %v", selected)
	}
	main := 0
	for _, m := range list {
		if m.Main {
			main++
		}
	}
	if main != 1 {
		t.Fatalf("the build list must name exactly one main module, got %d", main)
	}
}

func TestGateCreditsAdvisoriesOnlyForModulesFromThePublicProxyAndChecksumDatabase(t *testing.T) {
	cases := map[string]func(*resolution){
		"private module":        func(r *resolution) { r.private = "example.com/*" },
		"private prefix":        func(r *resolution) { r.private = "other.org,example.com" },
		"no proxy match":        func(r *resolution) { r.noProxy = "example.com/lib" },
		"no checksum database":  func(r *resolution) { r.noSumDB = "example.com" },
		"checksum database off": func(r *resolution) { r.sumDB = "off" },
		"direct source":         func(r *resolution) { r.proxy = "direct" },
		"another proxy first":   func(r *resolution) { r.proxy = "https://goproxy.example.net,https://proxy.golang.org,direct" },
		"proxy off":             func(r *resolution) { r.proxy = "off" },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
			fakeBuildLists(t, upgrade())
			withResolution(t, change)
			osv := libFix()
			err, _, errOut := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
			if err == nil || !refusedLine(errOut) {
				t.Fatalf("a module outside the public path keeps the ordinary window, got err=%v\n%s", err, errOut)
			}
			if len(osv.queries) != 0 {
				t.Fatalf("OSV must not be asked about it, got %v", osv.queries)
			}
		})
	}
	t.Run("unreadable environment", func(t *testing.T) {
		dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
		fakeBuildLists(t, upgrade())
		withResolution(t, nil)
		resolutionErr = errors.New("go env failed")
		osv := libFix()
		err, _, _ := runGateRoots(t, youngLib(), osv, "main", filepath.Join(dir, "go.sum"))
		if err == nil || len(osv.queries) != 0 {
			t.Fatalf("an unreadable environment must refuse before asking OSV: %v %v", err, osv.queries)
		}
	})
	t.Run("an unrelated private pattern does not block", func(t *testing.T) {
		dir := makeRepo(t, moduleFiles("example.com/app", oldSum), moduleFiles("example.com/app", newSum))
		fakeBuildLists(t, upgrade())
		withResolution(t, func(r *resolution) { r.private = "corp.example.net/*,example.org" })
		if err, _, errOut := runGateRoots(t, youngLib(), libFix(), "main", filepath.Join(dir, "go.sum")); err != nil {
			t.Fatalf("patterns that do not match the module must not block: %v\n%s", err, errOut)
		}
	})
}

func TestGoResolutionReadsTheRealEnvironment(t *testing.T) {
	r, err := goResolution(context.Background(), "../..")
	if err != nil || r.proxy == "" || r.sumDB == "" {
		t.Fatalf("go env must report GOPROXY and GOSUMDB: %+v, %v", r, err)
	}
}
