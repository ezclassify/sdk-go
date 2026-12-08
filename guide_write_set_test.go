package ezclassify

import (
	"encoding/json"
	"testing"
)

func decodeAssessment(t *testing.T, body string) DocumentGuideAssessment {
	t.Helper()
	var a DocumentGuideAssessment
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return a
}

func TestGuideWritesWritableSetWithInsertAndHostHeldEdit(t *testing.T) {
	a := decodeAssessment(t, `{"writes":{"writable":true,"refused":[],"edits":[
		{"scopeId":"part-1","target":{"start":4,"end":9},"replaces":"(A)","text":"(B)"},
		{"scopeId":"unmarked-1","target":{"start":12,"end":12},"replaces":"","text":"(C) "},
		{"scopeId":"surface-record","target":null,"replaces":"","text":"basis"}]}}`)
	w := a.Writes
	if w == nil || !w.Writable || len(w.Refused) != 0 || len(w.Edits) != 3 {
		t.Fatalf("unexpected write set: %+v", w)
	}
	var edit GuideEdit = w.Edits[0]
	if edit.ScopeID != "part-1" || edit.Target == nil || edit.Target.Start != 4 || edit.Target.End != 9 || edit.Replaces != "(A)" || edit.Text != "(B)" {
		t.Errorf("replace edit decoded wrong: %+v", edit)
	}
	if ins := w.Edits[1]; ins.Target == nil || ins.Target.Start != ins.Target.End || ins.Replaces != "" {
		t.Errorf("insert edit decoded wrong: %+v", ins)
	}
	if held := w.Edits[2]; held.Target != nil || held.Replaces != "" || held.Text != "basis" {
		t.Errorf("a scope outside the submitted text must decode with a nil target: %+v", held)
	}
}

func TestGuideWritesRefusedSetCarriesReasonsAndNoEdits(t *testing.T) {
	a := decodeAssessment(t, `{"writes":{"writable":false,"edits":[],"refused":[
		{"scopeId":"part-2","errors":[{"code":"x","message":"cannot be written safely","severity":"error"}]}]}}`)
	w := a.Writes
	if w == nil || w.Writable || len(w.Edits) != 0 || len(w.Refused) != 1 {
		t.Fatalf("unexpected write set: %+v", w)
	}
	var refusal GuideWriteRefusal = w.Refused[0]
	if refusal.ScopeID != "part-2" || len(refusal.Errors) != 1 || refusal.Errors[0].Message != "cannot be written safely" {
		t.Errorf("refusal decoded wrong: %+v", refusal)
	}
}

func TestGuideWritesIsNilWhenNoFindingIsAccepted(t *testing.T) {
	if a := decodeAssessment(t, `{"writes":null}`); a.Writes != nil {
		t.Errorf("a null writes must decode to nil, got %+v", a.Writes)
	}
}

func TestGuideNominationScopeAndCoveredDecode(t *testing.T) {
	var n GuideNomination
	if err := json.Unmarshal([]byte(`{"scopeId":"part-3","covered":true}`), &n); err != nil {
		t.Fatal(err)
	}
	if n.ScopeID != "part-3" || !n.Covered {
		t.Errorf("nomination decoded wrong: %+v", n)
	}
}
