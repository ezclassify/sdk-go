package api

import "testing"

// TestEnumsValid covers every Valid() method on every string-enum type in the
// generated package. Each test exercises every known constant (want true) plus
// one unknown value (want false) to hit the default arm.
func TestEnumsValid(t *testing.T) {
	t.Run("AssertionConfidence", func(t *testing.T) {
		for _, e := range []AssertionConfidence{
			Certain,
			Inferred,
			Repaired,
		} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if AssertionConfidence("bogus").Valid() {
			t.Error(`AssertionConfidence("bogus").Valid() = true`)
		}
	})

	t.Run("DocumentOverallVerdict", func(t *testing.T) {
		for _, e := range []DocumentOverallVerdict{
			InadequateCoverage,
			Mixed,
			Pass,
			ProceduralGap,
			Unmarked,
		} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if DocumentOverallVerdict("bogus").Valid() {
			t.Error(`DocumentOverallVerdict("bogus").Valid() = true`)
		}
	})

	t.Run("FixAction", func(t *testing.T) {
		for _, e := range []FixAction{Add, Remove, Reorder, Replace} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if FixAction("bogus").Valid() {
			t.Error(`FixAction("bogus").Valid() = true`)
		}
	})

	t.Run("ConceptNoticeType", func(t *testing.T) {
		for _, e := range []ConceptNoticeType{
			ConceptNoticeTypeAdmonition, ConceptNoticeTypeWarning,
		} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if ConceptNoticeType("bogus").Valid() {
			t.Error(`ConceptNoticeType("bogus").Valid() = true`)
		}
	})

	t.Run("ProcessingRole", func(t *testing.T) {
		for _, e := range []ProcessingRole{
			Part, Whole,
		} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if ProcessingRole("bogus").Valid() {
			t.Error(`ProcessingRole("bogus").Valid() = true`)
		}
	})

	t.Run("SuggestionSource", func(t *testing.T) {
		for _, e := range []SuggestionSource{SuggestionSourceAlias, SuggestionSourceParse, SuggestionSourcePreset} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if SuggestionSource("bogus").Valid() {
			t.Error(`SuggestionSource("bogus").Valid() = true`)
		}
	})

	t.Run("WarningKind", func(t *testing.T) {
		for _, e := range []WarningKind{
			WarningKindDeprecation, WarningKindNotice, WarningKindRule,
		} {
			if !e.Valid() {
				t.Errorf("%q.Valid() = false", e)
			}
		}
		if WarningKind("bogus").Valid() {
			t.Error(`WarningKind("bogus").Valid() = true`)
		}
	})
}
