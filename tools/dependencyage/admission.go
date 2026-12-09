package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// listTimeout bounds one "go list -m" run.
const listTimeout = 3 * time.Minute

// admission counts what the gate let through although it is inside the window.
type admission struct {
	fixes     []securityFix
	unchanged int
}

// selectedModule is one entry of the build list "go list -m -json all" prints.
type selectedModule struct {
	Path    string
	Version string
	Main    bool
	Replace *struct{ Path, Version string }
}

// listModules prints the selected build list for the module files in dir. It
// is a variable so tests can supply build lists without a module proxy.
var listModules = goListModules

// goListModules runs "go list -m -json all" in dir. That loads the module
// graph and verifies go.mod files against go.sum; it compiles nothing and runs
// no module code. The run may not change go.mod or go.sum, ignores a vendor
// tree, never switches toolchains, and uses a workspace only when workspace is
// set.
func goListModules(ctx context.Context, dir string, workspace bool) ([]selectedModule, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "list", "-m", "-json", "all")
	cmd.Dir = dir
	env := []string{}
	flags := ""
	for _, kv := range os.Environ() {
		switch {
		case strings.HasPrefix(kv, "GOFLAGS="):
			flags = strings.TrimPrefix(kv, "GOFLAGS=")
		case strings.HasPrefix(kv, "GOWORK="), strings.HasPrefix(kv, "GOTOOLCHAIN="):
		default:
			env = append(env, kv)
		}
	}
	env = append(env, "GOFLAGS="+strings.TrimSpace(flags+" -mod=readonly"), "GOTOOLCHAIN=local")
	if !workspace {
		env = append(env, "GOWORK=off")
	}
	cmd.Env = env
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list -m all failed in %s: %v: %s", dir, err, strings.TrimSpace(errOut.String()))
	}
	var list []selectedModule
	decoder := json.NewDecoder(&out)
	for {
		var m selectedModule
		err := decoder.Decode(&m)
		if errors.Is(err, io.EOF) {
			return list, nil
		}
		if err != nil {
			return nil, fmt.Errorf("go list -m all printed an unreadable answer in %s: %w", dir, err)
		}
		list = append(list, m)
	}
}

// selection maps each selected third-party module path to its selected
// versions. A module replaced by a local directory is first-party and left
// out; one replaced by another module is judged as that module.
func selection(list []selectedModule) map[string]map[string]bool {
	selected := map[string]map[string]bool{}
	for _, m := range list {
		path, version := m.Path, m.Version
		if m.Main || strings.HasPrefix(path, firstPartyPrefix) {
			continue
		}
		if m.Replace != nil {
			if m.Replace.Version == "" {
				continue
			}
			path, version = m.Replace.Path, m.Replace.Version
		}
		if strings.HasPrefix(path, firstPartyPrefix) {
			continue
		}
		if selected[path] == nil {
			selected[path] = map[string]bool{}
		}
		selected[path][version] = true
	}
	return selected
}

// resolution is how this Go environment resolves and verifies modules.
type resolution struct{ proxy, noProxy, private, noSumDB, sumDB string }

// readResolution reads the module resolution settings in effect in dir. It is
// a variable so tests can supply an environment.
var readResolution = goResolution

func goResolution(ctx context.Context, dir string) (resolution, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "env", "-json", "GOPROXY", "GONOPROXY", "GOPRIVATE", "GONOSUMDB", "GOSUMDB")
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return resolution{}, fmt.Errorf("go env failed in %s: %w", dir, err)
	}
	var env map[string]string
	if err := json.Unmarshal(out, &env); err != nil {
		return resolution{}, fmt.Errorf("go env printed an unreadable answer in %s: %w", dir, err)
	}
	return resolution{env["GOPROXY"], env["GONOPROXY"], env["GOPRIVATE"], env["GONOSUMDB"], env["GOSUMDB"]}, nil
}

// publicSource reports whether Go resolves and verifies the module path
// through the public path this gate dates it on: the module proxy named by
// proxy first, with no GONOPROXY, GOPRIVATE or GONOSUMDB pattern matching the
// path and the checksum database not switched off. A module from a private or
// direct source is not one OSV describes.
func (r resolution) publicSource(proxy, modulePath string) bool {
	first, _, _ := strings.Cut(strings.NewReplacer("|", ",").Replace(r.proxy), ",")
	want, err1 := url.Parse(proxy)
	got, err2 := url.Parse(first)
	if err1 != nil || err2 != nil || got.Host == "" || got.Scheme != want.Scheme || got.Host != want.Host {
		return false
	}
	if r.sumDB == "off" {
		return false
	}
	for _, patterns := range []string{r.noProxy, r.private, r.noSumDB} {
		if matchesPrefixPatterns(patterns, modulePath) {
			return false
		}
	}
	return true
}

// matchesPrefixPatterns applies Go's GOPRIVATE-style matching: a
// comma-separated list of glob patterns, each matched against the leading
// path elements of the module path.
func matchesPrefixPatterns(patterns, modulePath string) bool {
	for _, pattern := range strings.Split(patterns, ",") {
		pattern = strings.TrimSuffix(strings.TrimSpace(pattern), "/")
		if pattern == "" {
			continue
		}
		elements := strings.Count(pattern, "/") + 1
		parts := strings.SplitN(modulePath, "/", elements+1)
		if len(parts) < elements {
			continue
		}
		if ok, _ := path.Match(pattern, strings.Join(parts[:elements], "/")); ok {
			return true
		}
	}
	return false
}

// moduleRoot is what the gate knows about one module root (a directory with
// its own go.mod and go.sum): what the base and the candidate select and the
// go.sum lines each records. A root is compared only with itself.
type moduleRoot struct {
	sums     string
	cand     map[string]map[string]bool
	candSums lockSums
	base     map[string]map[string]bool
	baseSums lockSums
	// source says how modules resolve for this root; sourceErr is why it is
	// unknown, which leaves every fix refused.
	source    resolution
	sourceErr error
	err       error
}

// buildRoot gathers the evidence for one module root. Any failure leaves err
// set, which admits nothing for the root.
func buildRoot(ctx context.Context, gosum, baseRef string, discovered *string) moduleRoot {
	root := moduleRoot{sums: gosum, candSums: lockSums{}, baseSums: lockSums{}}
	dir := filepath.Dir(gosum)
	file, err := os.Open(gosum)
	if err != nil {
		root.err = err
		return root
	}
	err = thirdPartyModules(file, root.candSums)
	file.Close()
	if err != nil {
		root.err = err
		return root
	}
	commit, err := baseCommit(ctx, dir, baseRef, discovered)
	if err != nil {
		root.err = err
		return root
	}
	exported, workspace, err := exportBase(ctx, dir, commit)
	if err != nil {
		root.err = err
		return root
	}
	defer os.RemoveAll(exported)
	sums, err := os.ReadFile(filepath.Join(exported, "go.sum"))
	if err == nil {
		err = thirdPartyModules(bytes.NewReader(sums), root.baseSums)
	}
	if err != nil {
		root.err = fmt.Errorf("%s could not be parsed at the base commit %s", gosum, commit)
		return root
	}
	baseList, err := listModules(ctx, exported, workspace)
	if err != nil {
		root.err = fmt.Errorf("the base build list could not be produced: %w", err)
		return root
	}
	candList, err := listModules(ctx, dir, fileExists(filepath.Join(dir, "go.work")))
	if err != nil {
		root.err = fmt.Errorf("the candidate build list could not be produced: %w", err)
		return root
	}
	root.base, root.cand = selection(baseList), selection(candList)
	root.source, root.sourceErr = readResolution(ctx, dir)
	return root
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// exportBase writes the module files of the root in dir, as the base commit
// has them, into a fresh temporary directory: go.mod and go.sum, and a
// workspace file with its sums when the root has one. It reports whether a
// workspace was exported. The caller removes the directory.
func exportBase(ctx context.Context, dir, commit string) (string, bool, error) {
	exported, err := os.MkdirTemp("", "dependencyage-base-")
	if err != nil {
		return "", false, err
	}
	workspace := false
	for _, name := range []string{"go.mod", "go.sum", "go.work", "go.work.sum"} {
		spec := commit + ":./" + name
		if _, err := git(ctx, dir, "cat-file", "-e", spec); err != nil {
			if name == "go.mod" || name == "go.sum" {
				os.RemoveAll(exported)
				return "", false, fmt.Errorf("%s is not in %s at the base commit %s", name, dir, commit)
			}
			continue
		}
		text, err := git(ctx, dir, "show", spec)
		if err == nil {
			err = os.WriteFile(filepath.Join(exported, name), []byte(text), 0o600)
		}
		if err != nil {
			os.RemoveAll(exported)
			return "", false, fmt.Errorf("%s could not be read in %s at the base commit %s", name, dir, commit)
		}
		workspace = workspace || name == "go.work"
	}
	return exported, workspace, nil
}

// baseCommit names the commit whose module files are the base for dir. A given
// ref is read through its merge base with HEAD, or its own tip when a shallow
// history has no merge base. With no ref, the commit comes from the CI event.
func baseCommit(ctx context.Context, dir, baseRef string, discovered *string) (string, error) {
	if baseRef != "" {
		out, err := git(ctx, dir, "merge-base", "HEAD", baseRef)
		if err != nil {
			out, err = git(ctx, dir, "rev-parse", baseRef+"^{commit}")
		}
		if err != nil {
			return "", fmt.Errorf("the base %s could not be read", baseRef)
		}
		return strings.TrimSpace(out), nil
	}
	if *discovered == "" {
		*discovered = discoverBase(ctx, dir)
	}
	if *discovered == "" {
		return "", errors.New("the base could not be read: no base ref was given and the CI event names none")
	}
	return *discovered, nil
}

// zeroCommit matches the all-zero id GitHub reports as the "before" of a
// push that creates a branch.
var zeroCommit = regexp.MustCompile(`^0+$`)

// commitID matches a full git object id.
var commitID = regexp.MustCompile(`^[0-9a-f]{40,64}$`)

// discoverBase names the base commit the CI event records: the base of a pull
// request, or the commit before a push. The exact commit is used, never the
// moving tip of a branch, and is fetched when the checkout lacks it. It
// returns "" when the event names no usable commit or the commit cannot be
// read.
func discoverBase(ctx context.Context, dir string) string {
	eventPath := os.Getenv("GITHUB_EVENT_PATH")
	if eventPath == "" {
		return ""
	}
	raw, err := os.ReadFile(eventPath)
	if err != nil {
		return ""
	}
	var event struct {
		Before      string `json:"before"`
		PullRequest *struct {
			Base struct {
				SHA string `json:"sha"`
			} `json:"base"`
		} `json:"pull_request"`
	}
	if json.Unmarshal(raw, &event) != nil {
		return ""
	}
	sha := event.Before
	if event.PullRequest != nil {
		sha = event.PullRequest.Base.SHA
	}
	if !commitID.MatchString(sha) || zeroCommit.MatchString(sha) {
		return ""
	}
	if _, err := git(ctx, dir, "cat-file", "-e", sha+"^{commit}"); err != nil {
		if _, err := git(ctx, dir, "fetch", "--no-tags", "--depth=1", "origin", sha); err != nil {
			return ""
		}
		if _, err := git(ctx, dir, "cat-file", "-e", sha+"^{commit}"); err != nil {
			return ""
		}
	}
	return sha
}

// git runs one git command in dir with the per-request timeout.
func git(ctx context.Context, dir string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", dir}, args...)...)
	cmd.Stdout = &out
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return out.String(), nil
}

// outcome is how one module root judged a module version inside the window.
type outcome struct {
	unchanged bool
	fix       *securityFix
	unknown   error
	refused   bool
}

// judgeInRoot decides one module version against one module root.
func judgeInRoot(ctx context.Context, osv *osvClient, root moduleRoot, proxy string, m module) outcome {
	candidate := root.candSums[m]
	if !hashesAreH1(candidate) || !root.cand[m.Path][m.Version] {
		return outcome{refused: true}
	}
	if baseSums := root.baseSums[m]; root.base[m.Path][m.Version] && sameSums(baseSums, candidate) {
		return outcome{unchanged: true}
	}
	// Advisories are credited only for modules that resolve from the public
	// proxy and checksum database path; this is decided before OSV is asked.
	if root.sourceErr != nil || !root.source.publicSource(proxy, m.Path) {
		return outcome{refused: true}
	}
	var replaced []string
	for version := range root.base[m.Path] {
		if !root.cand[m.Path][version] && hashesAreH1(root.baseSums[module{Path: m.Path, Version: version}]) {
			replaced = append(replaced, version)
		}
	}
	if len(replaced) == 0 {
		return outcome{refused: true}
	}
	sort.Strings(replaced)
	fix, err := judgeFix(ctx, osv, m, replaced)
	switch {
	case err != nil:
		return outcome{unknown: err}
	case fix == nil:
		return outcome{refused: true}
	}
	return outcome{fix: fix}
}

// hashesAreH1 reports whether the go.sum lines name at least one hash and all
// of them are h1 hashes.
func hashesAreH1(lines map[string]bool) bool {
	if len(lines) == 0 {
		return false
	}
	for line := range lines {
		if _, hash, ok := strings.Cut(line, " "); !ok || !strings.HasPrefix(hash, "h1:") {
			return false
		}
	}
	return true
}

// sameSums reports whether base records every hash current records for a
// module version, and at least one.
func sameSums(base, current map[string]bool) bool {
	if len(current) == 0 || len(base) == 0 {
		return false
	}
	for line := range current {
		if !base[line] {
			return false
		}
	}
	return true
}

// admitYoung splits the module versions first cached inside the window into
// those admitted (selected unchanged at the base, or a security fix), those
// still refused, and those the advisory source could not settle. Each module
// root is compared only with itself, and a module version is admitted only if
// every root that records it admits it. A root whose base cannot be read
// admits nothing.
func admitYoung(ctx context.Context, client *http.Client, advisoryAPI, proxy, baseRef string, gosums []string, young []finding, stderr io.Writer) (admission, []finding, []finding) {
	var admitted admission
	var refused, unknown []finding
	osv := newOSVClient(client, advisoryAPI)
	discovered := ""
	roots := map[string]*moduleRoot{}
	for _, f := range young {
		var outcomes []outcome
		for _, gosum := range gosums {
			root := roots[gosum]
			if root == nil {
				built := buildRoot(ctx, gosum, baseRef, &discovered)
				if built.err != nil {
					fmt.Fprintf(stderr, "Dependency quarantine: unchanged versions and security fixes cannot be admitted for %s: %v\n", gosum, built.err)
				}
				root = &built
				roots[gosum] = root
			}
			if len(root.candSums[f.Module]) == 0 {
				continue
			}
			if root.err != nil {
				outcomes = append(outcomes, outcome{refused: true})
				continue
			}
			outcomes = append(outcomes, judgeInRoot(ctx, osv, *root, proxy, f.Module))
		}
		if verdict := combine(f.Module, outcomes); verdict.unknown != nil {
			unknown = append(unknown, finding{Module: f.Module, Reason: "the advisory source could not confirm a security fix: " + verdict.unknown.Error()})
		} else if verdict.refused {
			refused = append(refused, f)
		} else if verdict.fix != nil {
			admitted.fixes = append(admitted.fixes, *verdict.fix)
		} else {
			admitted.unchanged++
		}
	}
	return admitted, refused, unknown
}

// combine merges the outcomes of the roots that record a module version.
func combine(m module, outcomes []outcome) outcome {
	if len(outcomes) == 0 {
		return outcome{refused: true}
	}
	merged := outcome{unchanged: true}
	for _, o := range outcomes {
		switch {
		case o.unknown != nil:
			return o
		case o.refused:
			merged.refused = true
		case o.fix != nil:
			if merged.fix == nil {
				merged.fix = &securityFix{module: m, fixedIn: map[string]string{}}
			}
			merged.fix.replaced = append(merged.fix.replaced, o.fix.replaced...)
			for id, fixed := range o.fix.fixedIn {
				merged.fix.fixedIn[id] = fixed
			}
		}
	}
	if merged.fix != nil {
		sort.Strings(merged.fix.replaced)
		merged.fix.replaced = uniqueStrings(merged.fix.replaced)
	}
	return merged
}

func uniqueStrings(sorted []string) []string {
	out := sorted[:0]
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}
