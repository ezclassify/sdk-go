package main

import (
	"context"
	"fmt"
	"sort"
	"strings"
)

// securityFix is a module version admitted because it replaces versions that
// carry advisories and is covered by the fix each of those advisories records.
type securityFix struct {
	module   module
	replaced []string
	// fixedIn maps each advisory id to the version that fixes it.
	fixedIn map[string]string
}

func (f securityFix) String() string {
	ids := make([]string, 0, len(f.fixedIn))
	for id := range f.fixedIn {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		ids[i] = id + " (fixed in " + f.fixedIn[id] + ")"
	}
	return fmt.Sprintf("%s replaces %s and clears %s", f.module, strings.Join(f.replaced, ", "), strings.Join(ids, ", "))
}

// judgeFix decides whether candidate is a security fix for the versions it
// replaced. It returns nil when it is not, and an error when the advisory
// source cannot answer.
//
// It is a fix only on affirmative evidence. Each replaced version must have at
// least one advisory, found among OSV's records, that an affected entry for
// exactly this module names and whose ranges contain that version. For every
// such advisory the interval containing the replaced version must close with a
// "fixed" event at or below the candidate; an open interval, or one closed by
// last_affected or limit, is no evidence, and neither is a version list. The
// candidate must lie outside every range and version list of every entry for
// this module in each advisory that names it, and the candidate itself must
// have no advisory. An entry that cannot be settled makes its advisory
// unresolved (see osvAffected.evaluate).
func judgeFix(ctx context.Context, osv *osvClient, candidate module, replaced []string) (*securityFix, error) {
	at, err := parseSemver(candidate.Version)
	if err != nil {
		return nil, nil
	}
	own, err := osv.advisories(ctx, candidate)
	if err != nil {
		return nil, err
	}
	if len(own) > 0 {
		return nil, nil
	}
	fix := &securityFix{module: candidate, replaced: replaced, fixedIn: map[string]string{}}
	for _, version := range replaced {
		old, err := parseSemver(version)
		if err != nil {
			return nil, nil
		}
		records, err := osv.advisories(ctx, module{Path: candidate.Path, Version: version})
		if err != nil {
			return nil, err
		}
		for _, record := range records {
			var entries []evaluatedEntry
			for _, entry := range record.affected {
				// Only entries that name exactly this module and ecosystem count.
				if entry.name != candidate.Path || entry.ecosystem != osvEcosystem {
					continue
				}
				evaluated, err := entry.evaluate()
				if err != nil {
					return nil, nil
				}
				entries = append(entries, evaluated)
			}
			counted := false
			var fixedText string
			var fixed semver
			for _, entry := range entries {
				// The candidate must be outside every entry for this module,
				// whether or not the entry contains the replaced version.
				if entry.lists(at) {
					return nil, nil
				}
				for _, span := range entry.spans {
					if span.contains(at) {
						return nil, nil
					}
				}
				contained := false
				for _, span := range entry.spans {
					if span.contains(old) {
						contained = true
						if span.end != "fixed" || at.compare(span.bound) < 0 {
							return nil, nil
						}
						if !counted || span.bound.compare(fixed) > 0 {
							fixed, fixedText = span.bound, span.boundText
						}
						counted = true
					}
				}
				// A version list shows the replaced version affected but gives
				// no fix.
				if !contained && entry.lists(old) {
					return nil, nil
				}
			}
			if !counted {
				continue
			}
			if previous, ok := fix.fixedIn[record.id]; !ok || previous < fixedText {
				fix.fixedIn[record.id] = fixedText
			}
		}
	}
	if len(fix.fixedIn) == 0 {
		return nil, nil
	}
	return fix, nil
}
