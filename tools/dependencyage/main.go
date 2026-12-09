// Command dependencyage is the dependency quarantine gate. It refuses
// third-party Go modules whose pinned version first reached the public module
// proxy inside a quarantine window, so a freshly compromised release has to sit
// on the proxy for a while before it can enter this repository's dependency
// tree.
//
// It reads go.sum rather than go.mod: go.sum names every module version the
// build graph resolved, including transitive ones, which is the set that
// matters. With no -gosum flag it checks every go.sum in the repository (the
// root module and each tool module) except those under vendor/ and testdata/.
// Modules under the ezclassify organization are first-party and exempt.
//
// A version's age is the time proxy.golang.org first cached it, as recorded by
// the module index (index.golang.org). The Time field of the proxy's
// <module>/@v/<version>.info answer is not used for age: it is the commit time,
// which whoever tags the version controls. The gate still asks the proxy for
// each .info, which confirms the proxy serves the version and makes the proxy
// cache it if it had not yet. It then reads the index from the start of the
// window until the index has caught up with the moment those lookups finished.
// A version the index lists inside that span is inside the window; a version it
// does not list was first cached before the window opened.
//
// The gate fails closed: a proxy or index that cannot be read, an answer that
// cannot be parsed, or an unreadable go.sum is a failure, never a silent pass.
// When the index rate limits or fails with a server error, the gate waits as
// the index asks (or backs off) and tries again. Every request has a timeout
// and the whole run has an overall bound, so a server that accepts
// connections and never answers, an index that keeps refusing, or an index
// that never catches up cannot hang the job.
//
// The gate judges what a change brings into the tree. Its base evidence is the
// build list Go itself selects, not the lines of go.sum or go.mod, which also
// list versions the build never selects. For each module root (a directory
// with its own go.mod and go.sum) the gate exports go.mod, go.sum and any
// go.work files from the base commit into a temporary directory and runs "go
// list -m -json all" there, then runs the same command on the working tree.
// That loads the module graph and checks go.mod files against go.sum; it
// compiles nothing and runs no module code. The run may not rewrite go.mod or
// go.sum, never switches toolchains, and is bounded by a timeout. A root is
// compared only with itself. A module replaced by a local directory is
// first-party and out of scope; one replaced by another module is judged as
// that module. If the base list cannot be produced, nothing is admitted for
// that root.
//
// A module version inside the window that the base selects too, with the same
// version and the same go.sum hashes, is not entering in this change and is
// admitted without an advisory query.
//
// Otherwise a module version inside the window is admitted only as a security
// fix, and only on affirmative evidence, and only for a module that resolves
// from the public path this gate dates it on: the module proxy named by -proxy
// (default https://proxy.golang.org), listed first in GOPROXY, with the
// checksum database on (GOSUMDB is not off, and the go.sum hashes it checks
// are the ones compared here). A module that GONOPROXY, GOPRIVATE or GONOSUMDB
// matches, a GOPROXY that does not start with that proxy, or a go environment
// that cannot be read keeps the ordinary window, decided before OSV is asked.
// An artifact is identified by module path, version and go.sum hashes.
//
// The versions a fix replaced are the ones the base selects for the module that
// the working tree no longer selects. OSV is asked about each replaced version
// and about the new one. Only affected entries that name exactly this module in
// the Go ecosystem count; an entry with no package, or for another package or
// ecosystem, is ignored. The new version is admitted when each replaced version
// has an advisory with a counted entry whose range contains it, the interval
// containing it closes with a "fixed" event at or below the new version, the new
// version lies outside every range and version list of every counted entry in
// those advisories, and the new version has no advisory of its own. Versions
// and range events are ordered and compared as semantic versions: the "v"
// prefix and "+incompatible" or other build metadata do not distinguish them,
// and pseudo-versions are pre-releases. A GIT range beside a SEMVER or
// ECOSYSTEM range in one entry is skipped. A record is unresolved, and the
// module keeps the ordinary window, when a counted entry has an open interval or
// one closed by last_affected or limit, an event or listed version that is not
// semantic, a range it cannot evaluate, or no range of a supported type and no
// versions list; or when a versions list is the only evidence that the replaced
// version is affected. A GIT-only entry whose versions list omits the replaced
// version does not apply. Withdrawn advisories are ignored, and a record
// without "affected" is completed from its own OSV record, which must carry the
// requested id and a well-formed "affected". A module with no base selection, an
// unreadable base, or an advisory source whose answer is malformed, incomplete
// (wrong envelope, bad continuation token, too many pages) or unreachable stays
// refused. OSV is asked only about module versions that are inside the window.
//
// The base is the merge base of HEAD and -base-ref, or the ref's own tip when
// a shallow history has no merge base. With no ref, the gate reads the CI
// event file (GITHUB_EVENT_PATH): the base of a pull request, or the commit
// before a push. That exact commit is used, fetched from origin when the
// checkout lacks it, never the moving tip of a branch.
//
// Usage:
//
//	go run ./tools/dependencyage [-days N] [-gosum PATH]... [-proxy URL] [-index URL]
//	    [-base-ref REF] [-advisory-api URL]
//
// -days, -proxy, -index, -base-ref and -advisory-api have environment forms:
// EZCLASSIFY_DEPENDENCY_AGE_DAYS, EZCLASSIFY_DEPENDENCY_AGE_PROXY,
// EZCLASSIFY_DEPENDENCY_AGE_INDEX, EZCLASSIFY_DEPENDENCY_AGE_BASE_REF (BASE_SHA, which
// CI sets, is used when it is absent)
// and EZCLASSIFY_DEPENDENCY_AGE_ADVISORY_API (the OSV endpoint).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// defaultQuarantineDays is long enough that a malicious release has usually
	// been reported and retracted, and short enough that ordinary upgrades are
	// not held up. Dependabot's cooldown matches it.
	defaultQuarantineDays = 7

	// defaultProxy is the public Go module proxy.
	defaultProxy = "https://proxy.golang.org"

	// defaultIndex is the feed of versions in the order defaultProxy first
	// cached them.
	defaultIndex = "https://index.golang.org/index"

	// defaultAdvisoryAPI is the OSV API, which answers which advisories affect
	// one exact module version.
	defaultAdvisoryAPI = "https://api.osv.dev"

	// osvEcosystem is OSV's name for Go modules.
	osvEcosystem = "Go"

	// maxAdvisoryPages is how many pages of advisories are read for one version
	// before the answer is called malformed.
	maxAdvisoryPages = 10

	// maxAdvisoryBytes bounds one advisory answer.
	maxAdvisoryBytes = 16 << 20

	// firstPartyPrefix is the module path prefix owned by this project.
	firstPartyPrefix = "github.com/ezclassify/"

	// requestTimeout bounds one proxy or index request.
	requestTimeout = 30 * time.Second

	// overallTimeout bounds the whole run; anything still unchecked at that
	// point is reported and fails the gate.
	overallTimeout = 15 * time.Minute

	// concurrency is the number of proxy lookups, and the number of index
	// segments read, in flight at once.
	concurrency = 4

	// indexPageSize is the largest page the index serves.
	indexPageSize = 2000

	// maxIndexPageBytes bounds one index page; a full page is about 300 KB.
	maxIndexPageBytes = 16 << 20

	day = 24 * time.Hour
)

// indexRetryPause is how long the gate waits before asking the index again
// when the index has not yet caught up with the end of the span it must cover.
// The index normally trails the proxy by seconds.
var indexRetryPause = 10 * time.Second

// maxIndexBackoff caps one wait between index requests when the index is
// rate limiting or failing.
const maxIndexBackoff = time.Minute

// module is one module version pinned by go.sum.
type module struct {
	Path    string
	Version string
}

func (m module) String() string { return m.Path + "@" + m.Version }

// finding is a module that failed the gate. Reason is set when its age could
// not be confirmed; otherwise FirstSeen is inside the window.
type finding struct {
	Module    module
	FirstSeen time.Time
	Clears    time.Time
	Reason    string
}

// pathList is a repeatable -gosum flag.
type pathList []string

func (p *pathList) String() string { return strings.Join(*p, ",") }

func (p *pathList) Set(v string) error {
	*p = append(*p, v)
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("dependencyage", flag.ContinueOnError)
	flags.SetOutput(stderr)
	days := flags.String("days", envOr("EZCLASSIFY_DEPENDENCY_AGE_DAYS", strconv.Itoa(defaultQuarantineDays)), "quarantine window in days")
	var gosums pathList
	flags.Var(&gosums, "gosum", "path to a go.sum to check; repeat for several (default: every go.sum in the repository)")
	baseRef := flags.String("base-ref", firstEnv("EZCLASSIFY_DEPENDENCY_AGE_BASE_REF", "BASE_SHA"), "git ref whose module files are the base for admitting security fixes and unchanged versions (default: the base commit the CI event records)")
	advisoryAPI := flags.String("advisory-api", envOr("EZCLASSIFY_DEPENDENCY_AGE_ADVISORY_API", defaultAdvisoryAPI), "OSV API base URL")
	proxy := flags.String("proxy", envOr("EZCLASSIFY_DEPENDENCY_AGE_PROXY", defaultProxy), "module proxy base URL")
	index := flags.String("index", envOr("EZCLASSIFY_DEPENDENCY_AGE_INDEX", defaultIndex), "module index URL")
	if err := flags.Parse(args); err != nil {
		return err
	}
	window, err := strconv.ParseFloat(*days, 64)
	if err != nil || window < 0 {
		return fmt.Errorf("quarantine window must be a non-negative number of days, got %q", *days)
	}
	if len(gosums) == 0 {
		if gosums, err = findGoSums("."); err != nil {
			return err
		}
	}

	modules, err := readGoSums(gosums)
	if err != nil {
		return err
	}
	if window == 0 {
		fmt.Fprintf(stdout, "Dependency quarantine window is 0 days; nothing to check (%d module version(s)).\n", len(modules))
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()
	findings := check(ctx, http.DefaultClient, strings.TrimRight(*proxy, "/"), *index, modules, time.Duration(window*float64(day)))

	var unknown, young []finding
	for _, f := range findings {
		if f.Reason != "" {
			unknown = append(unknown, f)
		} else {
			young = append(young, f)
		}
	}
	admitted := admission{}
	var fresh []finding
	if len(young) > 0 {
		var more []finding
		admitted, fresh, more = admitYoung(ctx, http.DefaultClient, strings.TrimRight(*advisoryAPI, "/"), strings.TrimRight(*proxy, "/"), *baseRef, gosums, young, stderr)
		unknown = append(unknown, more...)
		for _, fix := range admitted.fixes {
			fmt.Fprintf(stdout, "Dependency quarantine security fix: %s.\n", fix)
		}
	}
	if len(unknown) == 0 && len(fresh) == 0 {
		fmt.Fprintf(stdout, "Dependency quarantine passed: %d third-party module version(s) from %s.", len(modules), strings.Join(gosums, ", "))
		if len(admitted.fixes) > 0 || admitted.unchanged > 0 {
			fmt.Fprintf(stdout, " Admitted %d security fix(es) and %d module version(s) selected unchanged at the base; every other one reached the module proxy more than %s day(s) ago.\n", len(admitted.fixes), admitted.unchanged, *days)
		} else {
			fmt.Fprintf(stdout, " All reached the module proxy more than %s day(s) ago.\n", *days)
		}
		return nil
	}
	if len(unknown) > 0 {
		fmt.Fprintf(stderr, "Dependency quarantine: could not confirm the age of %d module version(s), so the gate fails closed.\n", len(unknown))
		for _, f := range unknown {
			fmt.Fprintf(stderr, "  %s: %s\n", f.Module, f.Reason)
		}
	}
	if len(fresh) > 0 {
		fmt.Fprintf(stderr, "Dependency quarantine: %d third-party module version(s) reached the module proxy less than %s day(s) ago.\n", len(fresh), *days)
		for _, f := range fresh {
			fmt.Fprintf(stderr, "  %s first seen %s, clears %s\n", f.Module, f.FirstSeen.UTC().Format(time.RFC3339), f.Clears.UTC().Format(time.RFC3339))
		}
		fmt.Fprintln(stderr, "Wait out the window, or pin an older version, before taking these in.")
	}
	return errors.New("dependency quarantine failed")
}

// firstEnv returns the first of the named environment variables that is set.
func firstEnv(names ...string) string {
	for _, name := range names {
		if v := os.Getenv(name); v != "" {
			return v
		}
	}
	return ""
}

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

// findGoSums returns every go.sum under root, sorted, skipping vendor/,
// testdata/ and hidden directories. Finding none is an error, so a gate run
// from the wrong directory cannot pass by checking nothing.
func findGoSums(root string) ([]string, error) {
	var found []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if path != root && (name == "vendor" || name == "testdata" || strings.HasPrefix(name, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() == "go.sum" {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("cannot search %s for go.sum files: %w", root, err)
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("no go.sum found under %s", root)
	}
	sort.Strings(found)
	return found, nil
}

// lockSums holds the go.sum lines of each module version, as "<version>[/go.mod] <hash>",
// so two go.sum files can be compared for the same bytes.
type lockSums map[module]map[string]bool

// readGoSums returns the distinct third-party module versions across the
// named go.sum files, sorted.
func readGoSums(paths []string) ([]module, error) {
	seen := lockSums{}
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("cannot read %s: %w", path, err)
		}
		err = thirdPartyModules(file, seen)
		file.Close()
		if err != nil {
			return nil, fmt.Errorf("cannot parse %s: %w", path, err)
		}
	}
	return sortedModules(seen), nil
}

func sortedModules(sums lockSums) []module {
	modules := make([]module, 0, len(sums))
	for m := range sums {
		modules = append(modules, m)
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].String() < modules[j].String() })
	return modules
}

// thirdPartyModules adds the third-party module versions in a go.sum stream,
// with their hashes, to seen. Each line is "<module> <version>[/go.mod] <hash>".
func thirdPartyModules(r io.Reader, seen lockSums) error {
	scanner := bufio.NewScanner(r)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return fmt.Errorf("line %d: expected \"<module> <version> <hash>\"", n)
		}
		if strings.HasPrefix(fields[0], firstPartyPrefix) {
			continue
		}
		m := module{Path: fields[0], Version: strings.TrimSuffix(fields[1], "/go.mod")}
		if seen[m] == nil {
			seen[m] = map[string]bool{}
		}
		seen[m][fields[1]+" "+fields[2]] = true
	}
	return scanner.Err()
}

// check returns the modules that fail the gate: those the proxy does not
// confirm, those first cached inside the window, and, when the index cannot be
// read, every module the index was needed for.
func check(ctx context.Context, client *http.Client, proxy, index string, modules []module, window time.Duration) []finding {
	var findings []finding
	served := confirmServed(ctx, client, proxy, modules, &findings)
	if len(served) > 0 {
		// Every served version was cached by the proxy no later than now, so an
		// index that reaches now lists it if it was first cached in the window.
		until := time.Now()
		firstSeen, err := scanIndex(ctx, client, index, until.Add(-window), until, served)
		for _, m := range modules {
			if !served[m] {
				continue
			}
			switch seen, ok := firstSeen[m]; {
			case err != nil:
				findings = append(findings, finding{Module: m, Reason: err.Error()})
			case ok:
				findings = append(findings, finding{Module: m, FirstSeen: seen, Clears: seen.Add(window)})
			}
		}
	}
	sort.Slice(findings, func(i, j int) bool { return findings[i].Module.String() < findings[j].Module.String() })
	return findings
}

// confirmServed asks the proxy for every module's .info and returns the set it
// serves. Each module it does not confirm is added to findings.
func confirmServed(ctx context.Context, client *http.Client, proxy string, modules []module, findings *[]finding) map[module]bool {
	var (
		mu     sync.Mutex
		served = map[module]bool{}
		wg     sync.WaitGroup
		slots  = make(chan struct{}, concurrency)
	)
	fail := func(m module, reason string) {
		mu.Lock()
		*findings = append(*findings, finding{Module: m, Reason: reason})
		mu.Unlock()
	}
	for _, m := range modules {
		wg.Add(1)
		go func() {
			defer wg.Done()
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				fail(m, "the run passed its overall time bound before it was checked")
				return
			}
			if err := proxyServes(ctx, client, proxy, m); err != nil {
				fail(m, err.Error())
				return
			}
			mu.Lock()
			served[m] = true
			mu.Unlock()
		}()
	}
	wg.Wait()
	return served
}

// proxyServes confirms the module proxy serves a version by fetching its
// .info. The answer's Time is the commit time and is not used.
func proxyServes(ctx context.Context, client *http.Client, proxy string, m module) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, proxy+"/"+escapePath(m.Path)+"/@v/"+escapePath(m.Version)+".info", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach the proxy: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the proxy answered %d; cannot confirm it serves this version", resp.StatusCode)
	}
	var info struct{ Version string }
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return fmt.Errorf("the proxy gave an unreadable answer: %w", err)
	}
	if info.Version != m.Version {
		return fmt.Errorf("the proxy answered for version %q", info.Version)
	}
	return nil
}

// busyError is an index answer that asks the caller to come back later: 429
// or a server error. retryAfter is the server's Retry-After, or zero.
type busyError struct {
	status     int
	retryAfter time.Duration
}

func (e *busyError) Error() string { return fmt.Sprintf("the index kept answering %d", e.status) }

// indexEntry is one line of the module index.
type indexEntry struct {
	Path      string
	Version   string
	Timestamp time.Time
}

// scanIndex reads the module index over [from, until) and returns the time
// each wanted version was first cached, for those cached in that span. The
// span is split into segments read in parallel. It fails if any segment
// cannot be read completely before ctx ends.
func scanIndex(ctx context.Context, client *http.Client, index string, from, until time.Time, want map[module]bool) (map[module]time.Time, error) {
	var (
		mu        sync.Mutex
		firstSeen = map[module]time.Time{}
		errs      []error
		wg        sync.WaitGroup
	)
	step := until.Sub(from) / concurrency
	for i := range concurrency {
		start := from.Add(time.Duration(i) * step)
		end := start.Add(step)
		if i == concurrency-1 {
			end = until
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := scanSegment(ctx, client, index, start, end, func(e indexEntry) {
				m := module{Path: e.Path, Version: e.Version}
				if !want[m] {
					return
				}
				mu.Lock()
				if seen, ok := firstSeen[m]; !ok || e.Timestamp.Before(seen) {
					firstSeen[m] = e.Timestamp
				}
				mu.Unlock()
			})
			if err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(errs) > 0 {
		return nil, fmt.Errorf("could not read the module index, so first-cache times are unconfirmed: %w", errs[0])
	}
	return firstSeen, nil
}

// scanSegment pages through the index from start and hands each entry with a
// timestamp in [start, end) to visit. It stops at the first entry at or after
// end. When the index ends before reaching end, it waits and asks again, until
// ctx ends.
func scanSegment(ctx context.Context, client *http.Client, index string, start, end time.Time, visit func(indexEntry)) error {
	since := start
	backoff := indexRetryPause
	for {
		page, err := indexPage(ctx, client, index, since)
		var busy *busyError
		if errors.As(err, &busy) {
			// The index is shedding load. Wait as long as it asks, or back off,
			// and ask again until ctx ends.
			wait := busy.retryAfter
			if wait <= 0 {
				wait = backoff
				backoff = min(2*backoff, maxIndexBackoff)
			}
			select {
			case <-ctx.Done():
				return fmt.Errorf("%w until the run ended", err)
			case <-time.After(min(wait, maxIndexBackoff)):
			}
			continue
		}
		if err != nil {
			return err
		}
		backoff = indexRetryPause
		for _, e := range page {
			if !e.Timestamp.Before(end) {
				return nil
			}
			if !e.Timestamp.Before(start) {
				visit(e)
			}
		}
		if len(page) == indexPageSize {
			last := page[len(page)-1].Timestamp
			if !last.After(since) {
				return fmt.Errorf("the index did not advance past %s", since.UTC().Format(time.RFC3339Nano))
			}
			since = last
			continue
		}
		// The index has nothing newer yet. It trails the proxy by seconds, so
		// wait briefly and ask again from the same point.
		if len(page) > 0 {
			since = page[len(page)-1].Timestamp
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("the index had not reached %s when the run ended", end.UTC().Format(time.RFC3339))
		case <-time.After(indexRetryPause):
		}
	}
}

// indexPage fetches one page of the index starting at since (inclusive).
func indexPage(ctx context.Context, client *http.Client, index string, since time.Time) ([]indexEntry, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	query := url.Values{"since": {since.UTC().Format(time.RFC3339Nano)}, "limit": {strconv.Itoa(indexPageSize)}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, index+"?"+query.Encode(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the index: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= http.StatusInternalServerError {
		seconds, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		return nil, &busyError{status: resp.StatusCode, retryAfter: time.Duration(seconds) * time.Second}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the index answered %d", resp.StatusCode)
	}
	var page []indexEntry
	decoder := json.NewDecoder(io.LimitReader(resp.Body, maxIndexPageBytes))
	for {
		var e indexEntry
		err := decoder.Decode(&e)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("the index gave an unreadable answer: %w", err)
		}
		if e.Path == "" || e.Version == "" || e.Timestamp.IsZero() {
			return nil, errors.New("the index gave an entry without a path, version or timestamp")
		}
		page = append(page, e)
	}
	if len(page) > indexPageSize {
		return nil, fmt.Errorf("the index returned %d entries for a page of %d", len(page), indexPageSize)
	}
	return page, nil
}

// escapePath applies the module proxy's case encoding: each upper-case letter
// becomes "!" followed by its lower-case form.
func escapePath(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'A' && r <= 'Z' {
			b.WriteByte('!')
			b.WriteRune(r + ('a' - 'A'))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
