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
	"sort"
)

// osvRecord is the part of an OSV advisory the gate reads.
type osvRecord struct {
	id       string
	affected []osvAffected
}

// osvAffected is one "affected" entry: a package and the versions it covers,
// as an explicit list and as ranges.
type osvAffected struct {
	name, ecosystem string
	hasVersions     bool
	versions        []string
	ranges          []osvRange
}

type osvRange struct {
	kind   string
	events []osvEvent
}

// osvEvent is one range event: kind is introduced, fixed, last_affected or
// limit.
type osvEvent struct{ kind, version string }

// osvClient reads advisories for exact module versions from an OSV API and
// remembers each answer for the run.
type osvClient struct {
	client *http.Client
	api    string
	cache  map[module][]osvRecord
}

func newOSVClient(client *http.Client, api string) *osvClient {
	return &osvClient{client: client, api: api, cache: map[module][]osvRecord{}}
}

// advisories returns the non-withdrawn advisories OSV records against one
// exact module version, each complete: a query record without "affected" is
// completed from its own record, which is validated like the query record. An
// answer that is not the documented shape is an error, so a broken source
// never reads as "no advisories".
func (o *osvClient) advisories(ctx context.Context, m module) ([]osvRecord, error) {
	if records, ok := o.cache[m]; ok {
		return records, nil
	}
	var records []osvRecord
	seen := map[string]bool{}
	pageToken := ""
	for page := 0; ; page++ {
		if page == maxAdvisoryPages {
			return nil, fmt.Errorf("%s sent more than %d pages for %s", o.api, maxAdvisoryPages, m)
		}
		query := map[string]any{"version": m.Version, "package": map[string]string{"name": m.Path, "ecosystem": osvEcosystem}}
		if pageToken != "" {
			query["page_token"] = pageToken
		}
		body, err := json.Marshal(query)
		if err != nil {
			return nil, err
		}
		answer, err := o.fetch(ctx, http.MethodPost, o.api+"/v1/query", body, m)
		if err != nil {
			return nil, err
		}
		vulns, next, err := parseQueryAnswer(answer)
		if err != nil {
			return nil, fmt.Errorf("%s sent a malformed answer for %s: %w", o.api, m, err)
		}
		for _, raw := range vulns {
			record, withdrawn, complete, err := parseRecord(raw)
			if err != nil {
				return nil, fmt.Errorf("%s sent a malformed advisory for %s: %w", o.api, m, err)
			}
			if !complete {
				detail, err := o.fetch(ctx, http.MethodGet, o.api+"/v1/vulns/"+url.PathEscape(record.id), nil, m)
				if err != nil {
					return nil, err
				}
				var detailed osvRecord
				detailed, withdrawn, complete, err = parseRecord(detail)
				if err != nil || !complete || detailed.id != record.id {
					return nil, fmt.Errorf("%s sent a malformed record for %s, needed for %s", o.api, record.id, m)
				}
				record = detailed
			}
			if withdrawn || seen[record.id] {
				continue
			}
			seen[record.id] = true
			records = append(records, record)
		}
		if next == "" {
			break
		}
		pageToken = next
	}
	o.cache[m] = records
	return records, nil
}

// fetch sends one request and decodes the JSON answer into a generic value.
func (o *osvClient) fetch(ctx context.Context, method, target string, body []byte, m module) (any, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach %s for %s: %w", o.api, m, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %d for %s", o.api, resp.StatusCode, m)
	}
	var value any
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxAdvisoryBytes)).Decode(&value); err != nil {
		return nil, fmt.Errorf("%s sent a malformed answer for %s: %w", o.api, m, err)
	}
	return value, nil
}

// parseQueryAnswer returns the "vulns" array and "next_page_token" of a query
// answer.
func parseQueryAnswer(answer any) ([]any, string, error) {
	object, ok := answer.(map[string]any)
	if !ok {
		return nil, "", errors.New("the answer is not an object")
	}
	var vulns []any
	if raw, present := object["vulns"]; present {
		if vulns, ok = raw.([]any); !ok {
			return nil, "", errors.New("vulns is not an array")
		}
	}
	next := ""
	if raw, present := object["next_page_token"]; present {
		if next, ok = raw.(string); !ok {
			return nil, "", errors.New("next_page_token is not a string")
		}
	}
	return vulns, next, nil
}

// parseRecord reads one advisory. withdrawn is whether it carries a
// "withdrawn" time; complete is whether it carries "affected".
func parseRecord(raw any) (record osvRecord, withdrawn, complete bool, err error) {
	object, ok := raw.(map[string]any)
	if !ok {
		return record, false, false, errors.New("an advisory is not an object")
	}
	if record.id, ok = object["id"].(string); !ok || record.id == "" {
		return record, false, false, errors.New("an advisory has no string id")
	}
	if w, present := object["withdrawn"]; present {
		if _, ok := w.(string); !ok {
			return record, false, false, fmt.Errorf("%s: withdrawn is not a string", record.id)
		}
		withdrawn = true
	}
	affected, present := object["affected"]
	if !present {
		return record, withdrawn, false, nil
	}
	list, ok := affected.([]any)
	if !ok {
		return record, false, false, fmt.Errorf("%s: affected is not an array", record.id)
	}
	for _, item := range list {
		entry, err := parseAffected(item)
		if err != nil {
			return record, false, false, fmt.Errorf("%s: %w", record.id, err)
		}
		record.affected = append(record.affected, entry)
	}
	return record, withdrawn, true, nil
}

func parseAffected(raw any) (entry osvAffected, err error) {
	object, ok := raw.(map[string]any)
	if !ok {
		return entry, errors.New("an affected entry is not an object")
	}
	// An entry with no package names nothing and is ignored by the judge; one
	// whose package is not an object with string name and ecosystem is malformed.
	if raw, present := object["package"]; present {
		pkg, ok := raw.(map[string]any)
		if !ok {
			return entry, errors.New("an affected package is not an object")
		}
		for key, target := range map[string]*string{"name": &entry.name, "ecosystem": &entry.ecosystem} {
			if value, present := pkg[key]; present {
				if *target, ok = value.(string); !ok {
					return entry, fmt.Errorf("an affected package %s is not a string", key)
				}
			}
		}
	}
	if versions, present := object["versions"]; present {
		entry.hasVersions = true
		list, ok := versions.([]any)
		if !ok {
			return entry, errors.New("versions is not an array")
		}
		for _, v := range list {
			s, ok := v.(string)
			if !ok {
				return entry, errors.New("a listed version is not a string")
			}
			entry.versions = append(entry.versions, s)
		}
	}
	if ranges, present := object["ranges"]; present {
		list, ok := ranges.([]any)
		if !ok {
			return entry, errors.New("ranges is not an array")
		}
		for _, r := range list {
			parsed, err := parseRange(r)
			if err != nil {
				return entry, err
			}
			entry.ranges = append(entry.ranges, parsed)
		}
	}
	return entry, nil
}

func parseRange(raw any) (r osvRange, err error) {
	object, ok := raw.(map[string]any)
	if !ok {
		return r, errors.New("a range is not an object")
	}
	if r.kind, ok = object["type"].(string); !ok {
		return r, errors.New("a range has no string type")
	}
	events, ok := object["events"].([]any)
	if !ok {
		return r, errors.New("a range has no events array")
	}
	for _, e := range events {
		object, ok := e.(map[string]any)
		if !ok {
			return r, errors.New("a range event is not an object")
		}
		event := osvEvent{}
		for kind, value := range object {
			version, ok := value.(string)
			if !ok {
				return r, errors.New("a range event version is not a string")
			}
			event = osvEvent{kind: kind, version: version}
		}
		r.events = append(r.events, event)
	}
	return r, nil
}

// interval is a span of affected versions: from introduced up to a bound. end
// says how the span closes: fixed and limit exclude the bound, last_affected
// includes it, and an open span has no end.
type interval struct {
	introduced semver
	end        string
	bound      semver
	boundText  string
}

func (i interval) contains(v semver) bool {
	if v.compare(i.introduced) < 0 {
		return false
	}
	switch i.end {
	case "fixed", "limit":
		return v.compare(i.bound) < 0
	case "last_affected":
		return v.compare(i.bound) <= 0
	}
	return true
}

// intervals evaluates a range into its spans, in version order. A range it
// cannot evaluate is an error: an unsupported type, an event it cannot parse,
// a closing event with nothing open, or no introduced event.
func (r osvRange) intervals() ([]interval, error) {
	if r.kind != "SEMVER" && r.kind != "ECOSYSTEM" {
		return nil, fmt.Errorf("range type %s is not evaluated", r.kind)
	}
	type parsed struct {
		kind string
		text string
		at   semver
	}
	events := make([]parsed, 0, len(r.events))
	for _, e := range r.events {
		switch e.kind {
		case "introduced", "fixed", "last_affected", "limit":
		default:
			return nil, fmt.Errorf("range event %q is not understood", e.kind)
		}
		text := e.version
		if e.kind == "introduced" && text == "0" {
			// "0" is the start of all versions, pre-releases of 0.0.0
			// included, so it is the lowest version that parses.
			text = "0.0.0-0"
		}
		at, err := parseSemver(text)
		if err != nil {
			return nil, err
		}
		events = append(events, parsed{e.kind, e.version, at})
	}
	sort.SliceStable(events, func(a, b int) bool { return events[a].at.compare(events[b].at) < 0 })
	var spans []interval
	var open *interval
	for _, e := range events {
		if e.kind == "introduced" {
			if open == nil {
				open = &interval{introduced: e.at}
			}
			continue
		}
		if open == nil {
			return nil, fmt.Errorf("range closes with %s before anything is introduced", e.kind)
		}
		open.end, open.bound, open.boundText = e.kind, e.at, e.text
		spans = append(spans, *open)
		open = nil
	}
	if open != nil {
		spans = append(spans, *open)
	}
	if len(spans) == 0 {
		return nil, errors.New("range has no introduced event")
	}
	return spans, nil
}

// evaluatedEntry is an affected entry for the queried module, reduced to what
// the judge compares: the intervals of its supported ranges and its explicitly
// listed versions.
type evaluatedEntry struct {
	spans  []interval
	listed []semver
}

// evaluate reads the entry for the judge. Ranges of an unsupported type (GIT)
// are skipped. It fails when the entry cannot be settled: a supported range it
// cannot evaluate, a listed version that is not a semantic version, or no
// supported range and no versions list at all.
func (a osvAffected) evaluate() (evaluatedEntry, error) {
	var e evaluatedEntry
	supported := false
	for _, r := range a.ranges {
		if r.kind != "SEMVER" && r.kind != "ECOSYSTEM" {
			continue
		}
		supported = true
		spans, err := r.intervals()
		if err != nil {
			return e, err
		}
		e.spans = append(e.spans, spans...)
	}
	for _, text := range a.versions {
		v, err := parseSemver(text)
		if err != nil {
			return e, err
		}
		e.listed = append(e.listed, v)
	}
	if !supported && !a.hasVersions {
		return e, errors.New("entry has no range of a supported type and no versions list")
	}
	return e, nil
}

// lists reports whether v is one of the explicitly listed versions, compared
// as semantic versions so build metadata does not distinguish them.
func (e evaluatedEntry) lists(v semver) bool {
	for _, other := range e.listed {
		if other.compare(v) == 0 {
			return true
		}
	}
	return false
}
