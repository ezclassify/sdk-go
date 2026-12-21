package ezclassify_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/ezclassify/sdk-go"
)

type recordedReq struct {
	method string
	path   string
	query  string
	body   string
}

func TestCategoryViewPositionOverridesRoundTrip(t *testing.T) {
	positions := ezclassify.CategoryPositionOverrides{"first": -1.25, "second": 2.5}
	category := ezclassify.CategoryView{ID: "level", PositionOverrides: &positions}
	encoded, err := json.Marshal(category)
	if err != nil {
		t.Fatal(err)
	}
	var decoded ezclassify.CategoryView
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.PositionOverrides == nil || (*decoded.PositionOverrides)["first"] != -1.25 || (*decoded.PositionOverrides)["second"] != 2.5 {
		t.Fatalf("positions did not round trip: %s", encoded)
	}
	var omitted ezclassify.CategoryView
	if err := json.Unmarshal([]byte(`{"id":"level"}`), &omitted); err != nil || omitted.PositionOverrides != nil {
		t.Fatalf("omitted positions = %+v, err = %v", omitted.PositionOverrides, err)
	}
	for _, malformed := range []string{`{"positionOverrides":[]}`, `{"positionOverrides":{"first":"1"}}`} {
		if err := json.Unmarshal([]byte(malformed), &omitted); err == nil {
			t.Fatalf("accepted malformed category: %s", malformed)
		}
	}
}

// ctxServer is an httptest stub for the /v1/ctx/* routes. It records every
// request and returns the canned body registered for the matching path suffix,
// always stamping the resolved-version header so the wrapper can surface it.
func ctxServer(t *testing.T, resolved string, routes map[string]string) (*httptest.Server, func() recordedReq) {
	t.Helper()
	var mu sync.Mutex
	var last recordedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		last = recordedReq{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, body: string(b)}
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		if resolved != "" {
			w.Header().Set("X-EzClassify-Resolved-Version", resolved)
		}
		for suffix, body := range routes {
			if strings.HasSuffix(r.URL.Path, suffix) {
				w.WriteHeader(http.StatusOK)
				if strings.Contains(r.URL.Path, "/scheme/") || strings.Contains(r.URL.Path, "/guide/") || strings.Contains(r.URL.Path, "/access/") || strings.Contains(r.URL.Path, "/document/") {
					projection := ""
					if strings.Contains(r.URL.Path, "/document/") {
						projection = `,"responseProjection":{"profile":"standard","detailsComplete":false,"omittedFields":[],"counts":{"nominations":0,"evidenceSpans":0,"guideUnits":0,"accessRuleResults":0,"contentRequirements":0,"contextRequirements":0}}`
					}
					body = contextFixture(r.URL.Path, `{"resolution":{"contextId":"c","resolvedVersion":"`+resolved+`","artifacts":[]},"result":`+body+projection+`}`)
				}
				_, _ = io.WriteString(w, body)
				return
			}
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"message":"no recording for `+r.URL.Path+`"}`)
	}))
	t.Cleanup(srv.Close)
	getLast := func() recordedReq {
		mu.Lock()
		defer mu.Unlock()
		return last
	}
	return srv, getLast
}

func ptr[T any](v T) *T { return &v }

// An omitted version binds the Context id alone: operation requests carry no
// version segment, so the Context token chooses the version.
func TestConnectWithoutVersionOmitsTheSegment(t *testing.T) {
	srv, last := ctxServer(t, "2.4.0", map[string]string{
		"/scheme/process": `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[]}`,
	})
	cx := ezclassify.Connect(srv.URL, "acme-ctx", "")
	if cx.Version() != "" {
		t.Fatalf("Version() = %q, want empty", cx.Version())
	}
	if cx.ID() != "acme-ctx" {
		t.Fatalf("ID() = %q, want acme-ctx", cx.ID())
	}
	if _, err := cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")}); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if got := last().path; got != "/v1/ctx/acme-ctx/scheme/process" {
		t.Fatalf("path = %q, want no version segment", got)
	}
	if cx.ResolvedVersion() != "2.4.0" {
		t.Fatalf("ResolvedVersion() = %q, want 2.4.0", cx.ResolvedVersion())
	}
}

// "latest" is a binding of its own and sends its segment.
func TestConnectLatestSendsTheSegment(t *testing.T) {
	srv, last := ctxServer(t, "2.4.0", map[string]string{
		"/scheme/process": `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[]}`,
	})
	cx := ezclassify.Connect(srv.URL, "acme-ctx", "latest")
	if _, err := cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")}); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if got := last().path; got != "/v1/ctx/acme-ctx/latest/scheme/process" {
		t.Fatalf("path = %q", got)
	}
}

// An omitted version leaves the choice to the Context token. The description
// has no URL without a version segment, so Describe reads it at "latest",
// which the runtime answers with the token's default version, and reports the
// version the server chose.
func TestOmittedVersionLetsTheServerChooseUnderAContextToken(t *testing.T) {
	var method, path, token string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path, token = r.Method, r.URL.Path, r.Header.Get("x-ezclassify-context-token")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-EzClassify-Resolved-Version", "1.4.0")
		_, _ = io.WriteString(w, fixtureAs[ezclassify.ContextDescription](`{"id":"acme-ctx","version":"1.4.0"}`))
	}))
	t.Cleanup(srv.Close)
	client := ezclassify.New(srv.URL, ezclassify.WithCredentials(ezclassify.RestClientCredentials{ContextToken: "signed-context"}))
	cx := ezclassify.ConnectWith(client, "acme-ctx", "")
	description, err := cx.Describe(context.Background())
	if err != nil {
		t.Fatalf("Describe: %v", err)
	}
	if method != http.MethodGet || path != "/v1/ctx/acme-ctx/latest" || token != "signed-context" {
		t.Fatalf("describe sent %s %s with token %q, want GET /v1/ctx/acme-ctx/latest with the Context token", method, path, token)
	}
	if description.Version != "1.4.0" || cx.ResolvedVersion() != "1.4.0" {
		t.Fatalf("description version %q, resolved %q, want the token default 1.4.0", description.Version, cx.ResolvedVersion())
	}
	if cx.Version() != "" {
		t.Fatalf("Version() = %q, want the binding to stay token-defaulted", cx.Version())
	}
}

func TestResolveSurfacesVersion(t *testing.T) {
	// The describe endpoint has no op suffix; match the bare context path.
	srv, last := ctxServer(t, "1.0.3", map[string]string{
		"/v1/ctx/acme-ctx/latest": fixtureAs[ezclassify.ContextDescription](`{"id":"acme-ctx","version":"1.0.3"}`),
	})
	cx := ezclassify.Connect(srv.URL, "acme-ctx", "latest")
	if err := cx.Resolve(context.Background()); err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if last().method != http.MethodGet {
		t.Fatalf("describe method = %q, want GET", last().method)
	}
	if cx.ResolvedVersion() != "1.0.3" {
		t.Fatalf("ResolvedVersion() = %q, want 1.0.3", cx.ResolvedVersion())
	}
}

func TestSchemeOps(t *testing.T) {
	ctx := context.Background()
	const ver = "1.0.0"
	srv, last := ctxServer(t, ver, map[string]string{
		"/scheme/process":                `{"valid":true,"rendered":"H","renders":{"marking/banner":{"rendered":"H","assessment":{"emitted":[{"conceptId":"L_H","categoryId":"level","value":"A&B"}],"omitted":[],"collapsed":[],"conflicts":[],"unrepresentable":[]}},"marking/portion":{"rendered":"(H)","assessment":{"emitted":[],"omitted":[],"collapsed":[],"conflicts":[],"unrepresentable":[]}}},"recognition":{"status":"complete","inputFormat":"marking/banner","role":"whole","scope":"marking","unmatched":[],"corrections":[{"span":{"start":0,"end":1},"original":"h","replacement":"H","reason":"case"}]},"inputWasValid":true,"assertions":[{"conceptId":"L_H","categoryId":"level","confidence":"certain","source":"parse","value":"A&B"}],"notices":[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true}],"suggestionsFor":{"level":{"suggestions":[{"kind":"concept","conceptId":"L_H","label":"H","categoryId":"level","name":"High","description":"High","order":1,"selected":false,"group":"Level","views":{}}],"warnings":[]}}}`,
		"/scheme/validate":               `{"valid":false,"rendered":"H","inputWasValid":false,"errors":[{"id":"e1","kind":"unmatched-token","message":"Could not read HGH. Did you mean HIGH?","didYouMean":[{"categoryId":"level","conceptId":"L_H"}]}],"recognition":{"status":"partial","inputFormat":"marking/banner","role":"whole","scope":"marking","unmatched":[{"span":{"start":2,"end":5},"text":"HGH"}]},"notices":[]}`,
		"/scheme/explain":                `{"input":"h","schemeId":"s","entries":[{"stage":"parse","action":"add","detail":"Read h as H.","conceptId":"L_H"}],"repairs":[],"validationErrors":[],"inferences":[],"finalAssertions":[],"rendered":"H"}`,
		"/scheme/suggest":                `{"suggestions":[{"kind":"concept","conceptId":"L_H","label":"H","categoryId":"level","name":"High","description":"High","order":1,"selected":false,"group":"Level","views":{}}],"warnings":[]}`,
		"/scheme/suggest-for-categories": `{"level":{"suggestions":[{"kind":"concept","conceptId":"L_H","label":"H","categoryId":"level","name":"High","description":"High","order":1,"selected":true,"group":"Level","views":{}}],"warnings":[]}}`,
		"/scheme/aggregate":              `{"valid":true,"rendered":"H","assertions":[],"notices":[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true}]}`,
		"/scheme/scan":                   `{"results":[{"marking":"H","span":{"start":4,"end":5},"defaultOutputFormat":"marking/banner","proposedFixes":[],"role":"whole","wrapped":false,"validation":{"valid":true,"inputWasValid":true,"rendered":"H","recognition":{"status":"complete","inputFormat":"marking/banner","role":"whole","scope":"marking","unmatched":[]}}}],"limits":{"status":"complete","regionsFound":1}}`,
		"/scheme/render":                 `{"rendered":"LEVEL-HIGH","assessment":{"emitted":[],"omitted":[],"collapsed":[],"conflicts":[],"unrepresentable":[]}}`,
		"/scheme/check-coverage":         `{"covered":false,"missing":[],"missingLabels":["HIGH"],"excess":[],"excessLabels":[],"rendered":"HIGH"}`,
		"/scheme/describe-concept":       `{"conceptId":"L_H","categoryId":"level","name":"High","lines":["High"]}`,
		"/scheme/diff":                   `{"added":[{"conceptId":"A","categoryId":"c","confidence":"certain","source":"parse"}],"removed":[],"common":[]}`,
		"/scheme/notices":                `[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true}]`,
		"/scheme/view":                   `{"id":"s","name":"Scheme","description":"d","categories":[],"uncategorized":[]}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", ver)

	proc, err := cx.Scheme.Process(ctx, ezclassify.ContextSchemeProcessRequest{
		Marking:    new("h"),
		Outputs:    &[]string{"marking/banner", "marking/portion"},
		SuggestFor: &[]string{"level"},
	})
	if err != nil || !proc.Result.Valid || proc.Result.Rendered != "H" {
		t.Fatalf("Process: %+v err=%v", proc, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/process")
	if got, want := last().body, `{"marking":"h","outputs":["marking/banner","marking/portion"],"suggestFor":["level"]}`; got != want {
		t.Fatalf("Process body = %s, want %s", got, want)
	}
	if len(proc.Result.Notices) != 1 || !proc.Result.Notices[0].Required {
		t.Fatalf("Process notices = %+v, want the one required notice off the result", proc.Result.Notices)
	}
	recognition := proc.Result.Recognition
	if recognition == nil || recognition.InputFormat == nil || *recognition.InputFormat != "marking/banner" ||
		recognition.Scope == nil || *recognition.Scope != "marking" || recognition.Role == nil || *recognition.Role != ezclassify.ProcessingRoleWhole {
		t.Fatalf("Process recognition = %+v, want the banner view of a whole", recognition)
	}
	if len(recognition.Corrections) != 1 || recognition.Corrections[0].Span.End != 1 || recognition.Corrections[0].Reason != ezclassify.RecognitionCorrectionReasonCase {
		t.Fatalf("Process corrections = %+v, want the one case correction", recognition.Corrections)
	}
	if len(proc.Result.Renders) != 2 || proc.Result.Renders["marking/banner"].Assessment.Emitted[0].Value == nil || *proc.Result.Renders["marking/banner"].Assessment.Emitted[0].Value != "A&B" {
		t.Fatalf("Process renders = %+v, want both named outputs and typed assertion value", proc.Result.Renders)
	}
	if proc.Result.SuggestionsFor == nil || len((*proc.Result.SuggestionsFor)["level"].Suggestions) != 1 {
		t.Fatalf("Process suggestionsFor = %+v, want the level picker", proc.Result.SuggestionsFor)
	}

	val, err := cx.Scheme.Validate(ctx, ezclassify.ContextSchemeValidateRequest{Marking: ptr("H HGH")})
	if err != nil || val.Result.Valid || val.Result.InputWasValid {
		t.Fatalf("Validate: %+v err=%v", val, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/validate")
	if len(val.Result.Errors) != 1 || val.Result.Errors[0].DidYouMean == nil || (*val.Result.Errors[0].DidYouMean)[0].ConceptID != "L_H" || (*val.Result.Errors[0].DidYouMean)[0].CategoryID != "level" {
		t.Fatalf("Validate errors = %+v, want the unread token with its did-you-mean concept", val.Result.Errors)
	}
	if val.Result.Recognition == nil || len(val.Result.Recognition.Unmatched) != 1 || val.Result.Recognition.Unmatched[0].Text != "HGH" {
		t.Fatalf("Validate recognition = %+v, want the unread span", val.Result.Recognition)
	}

	explained, err := cx.Scheme.Explain(ctx, ezclassify.ContextSchemeExplainRequest{Marking: new("h")})
	if err != nil || explained.Result.Rendered != "H" || len(explained.Result.Entries) != 1 {
		t.Fatalf("Explain: %+v err=%v", explained, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/explain")

	sug, err := cx.Scheme.Suggest(ctx, ezclassify.ContextSchemeSuggestRequest{Marking: ptr("L")})
	if err != nil || len(sug.Result.Suggestions) != 1 || sug.Result.Warnings == nil {
		t.Fatalf("Suggest: %+v err=%v", sug, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/suggest")

	byCategory, err := cx.Scheme.SuggestForCategories(ctx, ezclassify.ContextSchemeSuggestForCategoriesRequest{
		Assertions:  []ezclassify.Assertion{{ConceptID: "L_H", CategoryID: "level", Confidence: ezclassify.AssertionConfidenceCertain, Source: "stated"}},
		CategoryIDs: []string{"level"},
	})
	if err != nil {
		t.Fatalf("SuggestForCategories: %v", err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/suggest-for-categories")
	level, ok := byCategory.Result["level"]
	if !ok || len(level.Suggestions) != 1 {
		t.Fatalf("SuggestForCategories = %+v, want the selected level option under its category", byCategory.Result)
	}

	choice, err := level.Suggestions[0].ValueByDiscriminator()
	if concept, ok := choice.(ezclassify.ConceptSuggestion); err != nil || !ok || !concept.Selected {
		t.Fatalf("selected concept = %+v, %v", choice, err)
	}
	agg, err := cx.Scheme.Aggregate(ctx, ezclassify.ContextSchemeAggregateRequest{Markings: ptr([]string{"L", "H"})})
	if err != nil || agg.Result.Rendered != "H" {
		t.Fatalf("Aggregate: %+v err=%v", agg, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/aggregate")
	if len(agg.Result.Notices) != 1 || agg.Result.Notices[0].ConceptID != "H_CTRL" {
		t.Fatalf("Aggregate notices = %+v, want the one notice off the result", agg.Result.Notices)
	}

	scan, err := cx.Scheme.Scan(ctx, ezclassify.ContextSchemeScanRequest{Text: "doc H"})
	if err != nil ||
		len(scan.Result.Results) != 1 ||
		scan.Result.Results[0].Marking != "H" ||
		string(scan.Result.Limits.Status) != "complete" {
		t.Fatalf("Scan: %+v err=%v", scan, err)
	}
	region := scan.Result.Results[0]
	if region.DefaultOutputFormat != "marking/banner" || region.Role != ezclassify.ProcessingRoleWhole ||
		region.Validation.Recognition == nil || region.Validation.Recognition.InputFormat == nil || *region.Validation.Recognition.InputFormat != "marking/banner" {
		t.Fatalf("Scan region = %+v, want the banner view it was read as, written in it", region)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/scan")

	rendered, err := cx.Scheme.Render(ctx, ezclassify.ContextSchemeRenderRequest{Assertions: []ezclassify.Assertion{}, OutputFormat: ptr("banner"), Preservation: ptr(ezclassify.RenderPreservationFull)})
	if err != nil || rendered.Result.Rendered != "LEVEL-HIGH" {
		t.Fatalf("Render: %+v err=%v", rendered, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/render")
	if !strings.Contains(last().body, `"preservation":"full"`) || !strings.Contains(last().body, `"outputFormat":"banner"`) {
		t.Fatalf("Render request = %s, want format and full preservation", last().body)
	}

	cov, err := cx.Scheme.CheckCoverage(ctx, ezclassify.ContextSchemeCheckCoverageRequest{Parts: []string{"HIGH"}, Whole: "HIGH//H_CTRL"})
	if err != nil || cov.Result.Covered || len(cov.Result.MissingLabels) != 1 || cov.Result.Excess == nil || cov.Result.ExcessLabels == nil || len(cov.Result.ExcessLabels) != 0 {
		t.Fatalf("CheckCoverage: %+v err=%v", cov, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/check-coverage")

	desc, err := cx.Scheme.DescribeConcept(ctx, "L_H", "level", nil)
	if err != nil || desc.Result.Name != "High" {
		t.Fatalf("DescribeConcept: %+v err=%v", desc, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/describe-concept")
	if q := last().query; !strings.Contains(q, "conceptId=L_H") || !strings.Contains(q, "categoryId=level") {
		t.Fatalf("DescribeConcept query = %q", q)
	}

	diff, err := cx.Scheme.Diff(ctx, ezclassify.ContextSchemeDiffRequest{A: "A", B: "B"})
	if err != nil || len(diff.Result.Added) != 1 {
		t.Fatalf("Diff: %+v err=%v", diff, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/diff")

	notices, err := cx.Scheme.Notices(ctx, ezclassify.ContextSchemeNoticesRequest{Assertions: []ezclassify.Assertion{}})
	if err != nil || len(notices.Result) != 1 || !notices.Result[0].Required {
		t.Fatalf("Notices: %+v err=%v", notices, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/notices")
	// The standalone call stays for assertions a caller assembled itself. For a
	// marking it already processed, the notices are on the process result above.

	view, err := cx.Scheme.View(ctx)
	if err != nil || view.Result.Name != "Scheme" {
		t.Fatalf("View: %+v err=%v", view, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/scheme/view")
}

func TestGuideOps(t *testing.T) {
	ctx := context.Background()
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/guide/scan":     `[{"rule":{"artifact":{"kind":"guide","id":"g1","version":"1.0.0"},"ruleId":"r1","ruleDigest":"sha256:r1"},"name":"Rule","outcome":{"rendered":"H"},"matchedKeywords":["secret"],"spans":[],"guideId":"g1"}]`,
		"/guide/evaluate": `{"selectedRules":[],"activeComputedRules":[],"targets":[{"rendered":"H","scheme":{"id":"s","kind":"scheme","version":"1.0.0"},"effectiveMarkings":["H"]}],"breakdown":[],"contributingBreakdown":[]}`,
		"/guide/view":     `{"id":"g1","name":"Guide","description":"","categories":[],"uncategorized":[]}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", "1.0.0")

	scan, err := cx.Guide.Scan(ctx, ezclassify.ContextGuideScanRequest{Text: "secret"})
	if err != nil || len(scan.Result) != 1 || scan.Result[0].Rule.RuleID != "r1" {
		t.Fatalf("Guide.Scan: %+v err=%v", scan, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/guide/scan")
	assertNoSchemeID(t, last())

	guideID := "g1"
	ev, err := cx.Guide.Evaluate(ctx, ezclassify.ContextGuideEvaluateRequest{Selections: []ezclassify.GuideSelection{{GuideID: guideID, RuleIDs: []string{"r1"}}}})
	if err != nil || len(ev.Result.Targets) != 1 || ev.Result.Targets[0].Rendered != "H" {
		t.Fatalf("Guide.Evaluate: %+v err=%v", ev, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/guide/evaluate")
	assertNoSchemeID(t, last())
	selections := []ezclassify.GuideSelection{{GuideID: "g1", RuleIDs: []string{"r2"}}, {GuideID: "g2", RuleIDs: []string{"r2"}}}
	ev, err = cx.Guide.Evaluate(ctx, ezclassify.ContextGuideEvaluateRequest{Selections: selections})
	if err != nil || len(ev.Result.Targets) != 1 || ev.Result.Targets[0].Rendered != "H" {
		t.Fatalf("Guide.Evaluate selections: %+v err=%v", ev, err)
	}
	if got := last().body; got != `{"selections":[{"guideId":"g1","ruleIds":["r2"]},{"guideId":"g2","ruleIds":["r2"]}]}` {
		t.Fatalf("guide selections request body = %s", got)
	}

	gv, err := cx.Guide.View(ctx, ptr("g1"))
	if err != nil || gv.Result.Name != "Guide" {
		t.Fatalf("Guide.View: %+v err=%v", gv, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/guide/view")
}

func TestAccessOps(t *testing.T) {
	ctx := context.Background()
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/access/check": `{"granted":true,"rules":[{"rule":{"artifact":{"kind":"access","id":"ap","version":"1.0.0"},"ruleId":"r1","ruleDigest":"sha256:r1"},"name":"Clr","outcome":"granted"}]}`,
		"/access/describe-requirements": `{
			"marking":"TS//NF","assertions":[],
			"access":{"id":"ap","kind":"access","version":"1.0.0"},
			"scheme":{"id":"s","kind":"scheme","version":"1.0.0"},
			"appliedRules":[{"artifact":{"kind":"access","id":"ap","version":"1.0.0"},"ruleId":"r1","ruleDigest":"sha256:r1"}],
			"rules":[{
				"rule":{"artifact":{"kind":"access","id":"ap","version":"1.0.0"},"ruleId":"r1","ruleDigest":"sha256:r1"},
				"access":{"id":"ap","kind":"access","version":"1.0.0"},
				"scheme":{"id":"s","kind":"scheme","version":"1.0.0"},
				"name":"Nationality","description":"US only","attributesNeeded":["nationality"],"dependsOn":[],"overrides":[]
			}],
			"combinedAttributesNeeded":["nationality"]
		}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", "1.0.0")

	dec, err := cx.Access.Check(ctx, ezclassify.ContextAccessCheckRequest{
		UserAttributes: map[string]interface{}{"clearance": "HIGH"},
		Assertions:     &[]ezclassify.Assertion{{ConceptID: "L_H", CategoryID: "level", Confidence: "certain", Source: "parse"}},
	})
	if err != nil || !dec.Result.Granted || len(dec.Result.Rules) != 1 || dec.Result.Rules[0].Outcome != ezclassify.AccessRuleResultOutcomeGranted || dec.Result.Rules[0].Rule.RuleID != "r1" {
		t.Fatalf("Access.Check: %+v err=%v", dec, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/access/check")
	assertNoSchemeID(t, last())
	if !strings.Contains(last().body, "userAttributes") {
		t.Fatalf("Access.Check body missing userAttributes: %s", last().body)
	}

	req, err := cx.Access.DescribeRequirements(ctx, ezclassify.ContextAccessDescribeRequirementsRequest{Marking: ptr("TS//NF")})
	if err != nil || !slices.Equal(req.Result.CombinedAttributesNeeded, []string{"nationality"}) || len(req.Result.AppliedRules) != 1 || req.Result.AppliedRules[0].RuleID != "r1" {
		t.Fatalf("Access.DescribeRequirements: %+v err=%v", req, err)
	}
	if rules := req.Result.Rules; len(rules) != 1 || rules[0].Description == nil || *rules[0].Description != "US only" || !slices.Equal(rules[0].AttributesNeeded, req.Result.CombinedAttributesNeeded) {
		t.Fatalf("access rules = %+v", rules)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/access/describe-requirements")
}

func TestDocumentAudit(t *testing.T) {
	ctx := context.Background()
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/document/audit": `{"whole":"TS//NF","wholes":[],"parts":[],"unmarkedSpans":[],"proceduralFlags":["unmarked-content"],"overallVerdict":"mixed"}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", "1.0.0")

	rep, err := cx.Document.Audit(ctx, ezclassify.ContextDocumentAuditRequest{Text: "a doc"})
	if err != nil || rep.Result.Whole == nil || *rep.Result.Whole != "TS//NF" || string(rep.Result.OverallVerdict) != "mixed" {
		t.Fatalf("Document.Audit: %+v err=%v", rep, err)
	}
	assertPath(t, last(), "/v1/ctx/c/1.0.0/document/audit")
	if !strings.Contains(last().body, `"text":"a doc"`) {
		t.Fatalf("audit body = %s", last().body)
	}
}

func TestDocumentErrorsPreserveStatusAndStableDetail(t *testing.T) {
	tests := []struct {
		name   string
		status int
		call   func(*ezclassify.EzClassifyContext) error
		detail string
	}{
		{"decide unknown finding", http.StatusBadRequest, func(cx *ezclassify.EzClassifyContext) error {
			_, err := cx.Document.Decide(context.Background(), decideRequest)
			return err
		}, "unknown-finding"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(test.status)
				_, _ = io.WriteString(w, `{"message":"request failed","code":"INVALID_INPUT","detail":{"reason":"`+test.detail+`"}}`)
			}))
			t.Cleanup(srv.Close)
			err := test.call(ezclassify.Connect(srv.URL, "ctx", "1.0.0"))
			var apiErr *ezclassify.APIError
			if !errors.As(err, &apiErr) {
				t.Fatalf("error = %T(%v), want *APIError", err, err)
			}
			if apiErr.StatusCode != test.status || apiErr.Response == nil || apiErr.Response.Detail == nil || apiErr.Response.Detail.Reason == nil || *apiErr.Response.Detail.Reason != test.detail {
				t.Fatalf("typed error = %+v", apiErr)
			}
		})
	}
}

func TestTextOperationsRejectInvalidUTF8BeforeSerialization(t *testing.T) {
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	cx := ezclassify.Connect(srv.URL, "ctx", "1.0.0")
	invalid := string([]byte{0xff})

	tests := []struct {
		name string
		call func() error
		op   string
	}{
		{"audit", func() error {
			_, err := cx.Document.Audit(context.Background(), ezclassify.ContextDocumentAuditRequest{Text: invalid})
			return err
		}, "document.audit"},
		{"scheme scan", func() error {
			_, err := cx.Scheme.Scan(context.Background(), ezclassify.ContextSchemeScanRequest{Text: invalid})
			return err
		}, "scheme.scan"},
		{"guide scan", func() error {
			_, err := cx.Guide.Scan(context.Background(), ezclassify.ContextGuideScanRequest{Text: invalid})
			return err
		}, "guide.scan"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.call()
			var inputErr *ezclassify.InvalidInputError
			if !errors.As(err, &inputErr) || inputErr.Op != test.op || inputErr.Detail == nil || inputErr.Detail.Reason == nil || *inputErr.Detail.Reason != "invalid-unicode" {
				t.Fatalf("error = %T(%v), want typed invalid-unicode for %s", err, err, test.op)
			}
			if strings.Contains(err.Error(), invalid) {
				t.Fatal("invalid input error echoed document content")
			}
		})
	}
	if requests != 0 {
		t.Fatalf("server received %d requests, want 0", requests)
	}
}

func TestCtxOpPropagatesServerError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"code":"NOT_FOUND","message":"Context not found.","detail":{"resource":{"kind":"context","id":"missing-context"}}}`)
	}))
	t.Cleanup(srv.Close)
	cx := ezclassify.Connect(srv.URL, "missing", "1.0.0")
	if _, err := cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")}); err == nil {
		t.Fatal("expected error on 404, got nil")
	}
}

func TestContextProcessRoute(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fixtureAs[ezclassify.ContextSchemeProcessResult](`{"resolution":{"contextId":"tlp","requestedVersion":"latest","resolvedVersion":"1.0.0","artifacts":[]},"result":{"valid":true,"rendered":"H","inputWasValid":true,"assertions":[],"errors":[],"warnings":[],"appliedFixes":[],"proposedFixes":[],"notices":[],"assessment":{"emitted":[],"omitted":[],"collapsed":[],"conflicts":[],"unrepresentable":[]},"renders":{}}}`))
	}))
	t.Cleanup(srv.Close)
	cx := ezclassify.Connect(srv.URL, "tlp", "latest")
	resp, err := cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if err != nil {
		t.Fatalf("context Scheme.Process: %v", err)
	}
	if !resp.Result.Valid {
		t.Fatalf("context Scheme.Process result = %+v", resp.Result)
	}
	if gotPath != "/v1/ctx/tlp/latest/scheme/process" {
		t.Fatalf("path = %q", gotPath)
	}
}

// An unset option must leave its field off the wire so the server applies its
// default, and a set one must reach it.
func TestScanSendsSetOptionsAndOmitsUnsetOnes(t *testing.T) {
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/scheme/scan": `{"results":[],"limits":{"status":"complete","regionsFound":0}}`,
	})
	cx := ezclassify.Connect(srv.URL, "tlp", "1.0.0")

	_, _ = cx.Scheme.Scan(context.Background(), ezclassify.ContextSchemeScanRequest{Text: "H", OutputFormat: ptr("banner")})
	if got, want := last().body, `{"outputFormat":"banner","text":"H"}`; got != want {
		t.Errorf("body with OutputFormat = %s, want %s", got, want)
	}

	_, _ = cx.Scheme.Scan(context.Background(), ezclassify.ContextSchemeScanRequest{Text: "H"})
	if got, want := last().body, `{"text":"H"}`; got != want {
		t.Errorf("body with no options = %s, want %s", got, want)
	}
}

// A process call names the outputs it wants rendered and the categories it
// wants picker options for. Neither is sent when the caller names none, and
// the answer carries no renders and no suggestions then, so an author asking
// for neither pays for neither.
func TestProcessNamesOutputsAndCategoriesOrOmitsThem(t *testing.T) {
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/scheme/process": `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[],"renders":{}}`,
	})
	cx := ezclassify.Connect(srv.URL, "tlp", "1.0.0")

	plain, err := cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if got, want := last().body, `{"marking":"H"}`; got != want {
		t.Errorf("body with no outputs or categories = %s, want %s", got, want)
	}
	if len(plain.Result.Renders) != 0 || plain.Result.SuggestionsFor != nil {
		t.Errorf("result = renders %v, suggestionsFor %v, want neither", plain.Result.Renders, plain.Result.SuggestionsFor)
	}

	_, _ = cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{
		Marking:    new("H"),
		Assertions: &[]ezclassify.Assertion{{ConceptID: "L_H", CategoryID: "level", Confidence: ezclassify.AssertionConfidenceCertain, Source: "stated"}},
		Outputs:    &[]string{"marking/portion"},
		SuggestFor: &[]string{"level", "audience"},
	})
	want := `{"assertions":[{"categoryId":"level","conceptId":"L_H","confidence":"certain","source":"stated"}],"marking":"H","outputs":["marking/portion"],"suggestFor":["level","audience"]}`
	if got := last().body; got != want {
		t.Errorf("body with typed text, chosen facts, outputs and categories = %s, want %s", got, want)
	}
}

// Validate takes the marking as text or as stated facts. Each goes out alone,
// so the server sees exactly what the caller stated and nothing the client
// filled in.
func TestValidateSendsTextOrFactsAsGiven(t *testing.T) {
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/scheme/validate": `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[]}`,
	})
	cx := ezclassify.Connect(srv.URL, "tlp", "1.0.0")

	_, _ = cx.Scheme.Validate(context.Background(), ezclassify.ContextSchemeValidateRequest{
		Marking: ptr("(H)"),
		Role:    ptr(ezclassify.ProcessingRolePart),
	})
	if got, want := last().body, `{"marking":"(H)","role":"part"}`; got != want {
		t.Errorf("validate body for text = %s, want %s", got, want)
	}

	_, _ = cx.Scheme.Validate(context.Background(), ezclassify.ContextSchemeValidateRequest{
		Assertions: &[]ezclassify.Assertion{{ConceptID: "L_H", CategoryID: "level", Confidence: ezclassify.AssertionConfidenceCertain, Source: "stated"}},
	})
	if got, want := last().body, `{"assertions":[{"categoryId":"level","conceptId":"L_H","confidence":"certain","source":"stated"}]}`; got != want {
		t.Errorf("validate body for facts = %s, want %s", got, want)
	}
}

func TestProcessAndValidateSendPartsOrOmitThem(t *testing.T) {
	srv, last := ctxServer(t, "1.0.0", map[string]string{
		"/scheme/process":  `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[]}`,
		"/scheme/validate": `{"valid":true,"rendered":"H","inputWasValid":true}`,
	})
	cx := ezclassify.Connect(srv.URL, "tlp", "1.0.0")

	_, _ = cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{
		Marking: new("H"), Document: &ezclassify.MarkingDocument{Parts: &[]string{"H//A", "H//B"}},
	})
	if got, want := last().body, `{"document":{"parts":["H//A","H//B"]},"marking":"H"}`; got != want {
		t.Errorf("process body with Parts set = %s, want %s", got, want)
	}

	_, _ = cx.Scheme.Process(context.Background(), ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if got, want := last().body, `{"marking":"H"}`; got != want {
		t.Errorf("process body with nil Parts = %s, want %s", got, want)
	}

	_, _ = cx.Scheme.Validate(context.Background(), ezclassify.ContextSchemeValidateRequest{
		Marking: ptr("H"), Document: &ezclassify.MarkingDocument{Parts: &[]string{"H//A"}},
	})
	if got, want := last().body, `{"document":{"parts":["H//A"]},"marking":"H"}`; got != want {
		t.Errorf("validate body with Parts set = %s, want %s", got, want)
	}

	_, _ = cx.Scheme.Validate(context.Background(), ezclassify.ContextSchemeValidateRequest{Marking: ptr("H")})
	if got, want := last().body, `{"marking":"H"}`; got != want {
		t.Errorf("validate body with nil Parts = %s, want %s", got, want)
	}
}

func TestContextSchemeLabelPresets(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `[{"id":"state-assessment-staff","label":"State Assessment Staff"}]`)
	}))
	t.Cleanup(srv.Close)
	presets, err := ezclassify.Connect(srv.URL, "cedar-valley-protection", "1.0.0").Scheme.LabelPresets(context.Background())
	if err != nil {
		t.Fatalf("LabelPresets: %v", err)
	}
	if presets == nil || len(*presets) != 1 || (*presets)[0].ID != "state-assessment-staff" {
		t.Fatalf("LabelPresets = %+v", presets)
	}
	if gotPath != "/v1/ctx/cedar-valley-protection/1.0.0/scheme/label-presets" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestSchemeSummaryCarriesTheDocumentsOwnMarking pins the scheme document's own
// whole marking on the summary: present as the document writes it, and nil
// when the document declares none.
func TestSchemeSummaryCarriesTheDocumentsOwnMarking(t *testing.T) {
	const plain = `"id":"levels","version":"1.0.0","name":"Levels","description":"d","hasParts":true,"hasWholeCategoryRequirements":false,"referenceSurfaceLabel":{"singular":"Handbook","plural":"Handbooks"}`
	for _, tc := range []struct {
		name string
		body string
		want *string
	}{
		{"marked", `{` + plain + `,"marking":"HIGH"}`, ptr("HIGH")},
		{"unmarked", `{` + plain + `}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, _ := ctxServer(t, "1.0.0", map[string]string{"/scheme": tc.body})
			summary, err := ezclassify.Connect(srv.URL, "c", "1.0.0").Scheme.Summary(context.Background())
			if err != nil {
				t.Fatalf("Summary: %v", err)
			}
			if (summary.Marking == nil) != (tc.want == nil) || (tc.want != nil && *summary.Marking != *tc.want) {
				t.Fatalf("Summary marking = %v, want %v", summary.Marking, tc.want)
			}
		})
	}
}

// TestSchemeSummaryCarriesHasParts pins that the summary reports whether the
// scheme declares parts and whether it names categories a whole marking must
// carry, for both answers of each.
func TestSchemeSummaryCarriesHasParts(t *testing.T) {
	const rest = `"id":"levels","version":"1.0.0","name":"Levels","referenceSurfaceLabel":{"singular":"Handbook","plural":"Handbooks"}`
	for _, want := range []bool{true, false} {
		name := "withoutParts"
		if want {
			name = "withParts"
		}
		t.Run(name, func(t *testing.T) {
			body := `{` + rest + `,"hasParts":` + strconv.FormatBool(want) + `,"hasWholeCategoryRequirements":` + strconv.FormatBool(!want) + `}`
			srv, _ := ctxServer(t, "1.0.0", map[string]string{"/scheme": body})
			summary, err := ezclassify.Connect(srv.URL, "c", "1.0.0").Scheme.Summary(context.Background())
			if err != nil {
				t.Fatalf("Summary: %v", err)
			}
			if summary.HasParts != want {
				t.Fatalf("Summary HasParts = %v, want %v", summary.HasParts, want)
			}
			if summary.HasWholeCategoryRequirements != !want {
				t.Fatalf("Summary HasWholeCategoryRequirements = %v, want %v", summary.HasWholeCategoryRequirements, !want)
			}
		})
	}
}

// TestSchemeSummaryOfASchemeWithoutADescription pins that a scheme document
// may have no description: the runtime leaves the member out and the summary
// still decodes, with a nil Description.
func TestSchemeSummaryOfASchemeWithoutADescription(t *testing.T) {
	const body = `{"id":"levels","version":"1.0.0","name":"Levels","hasParts":true,"hasWholeCategoryRequirements":false,"referenceSurfaceLabel":{"singular":"Handbook","plural":"Handbooks"}}`
	srv, _ := ctxServer(t, "1.0.0", map[string]string{"/scheme": body})
	summary, err := ezclassify.Connect(srv.URL, "c", "1.0.0").Scheme.Summary(context.Background())
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if summary.Description != nil {
		t.Fatalf("Summary description = %q, want nil", *summary.Description)
	}
	if summary.Name != "Levels" {
		t.Fatalf("Summary name = %q, want Levels", summary.Name)
	}
}

// TestContextSchemeScopes covers the Context-bound scopes operation. The response is an ordered array of scope
// entries, not a map, because a selector offers scopes in declaration order
// and a JSON object carries no order. This pins that shape and the ordering.
func TestContextSchemeScopes(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `[{"id":"public","label":"Public"},{"id":"internal","label":"Internal"}]`)
	}))
	t.Cleanup(srv.Close)
	result, err := ezclassify.Connect(srv.URL, "cedar-valley-protection", "1.0.0").Scheme.Scopes(context.Background())
	if err != nil {
		t.Fatalf("Scopes: %v", err)
	}
	if result == nil {
		t.Fatalf("Scopes = nil")
	}
	scopes := *result
	if len(scopes) != 2 {
		t.Fatalf("scopes length = %d, want 2", len(scopes))
	}
	if scopes[0].ID != "public" || scopes[0].Label != "Public" {
		t.Fatalf("scopes[0] = %+v, want id=public label=Public", scopes[0])
	}
	if scopes[1].ID != "internal" {
		t.Fatalf("scopes[1].ID = %q, want internal", scopes[1].ID)
	}
	if gotPath != "/v1/ctx/cedar-valley-protection/1.0.0/scheme/scopes" {
		t.Fatalf("path = %q", gotPath)
	}
}

// TestRichResultsCarryNotices pins the collected notices as a first-class
// member of the process and aggregate results. A caller that already processed
// a marking reads them off the result it has; the standalone notices call is
// for assertions it assembled some other way. The field is always sent, so the
// empty case has to decode as an empty list rather than a missing one.
func TestRichResultsCarryNotices(t *testing.T) {
	ctx := context.Background()
	const ver = "1.0.0"
	srv, _ := ctxServer(t, ver, map[string]string{
		"/scheme/process": `{"valid":true,"rendered":"H","inputWasValid":true,"assertions":[],` +
			`"notices":[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true},` +
			`{"conceptId":"H_ADV","conceptName":"Advisory","type":"info","text":"advisory","required":false}]}`,
		"/scheme/validate": `{"valid":true,"rendered":"H","inputWasValid":true,"notices":[]}`,
		"/scheme/aggregate": `{"valid":true,"rendered":"H","assertions":[],` +
			`"notices":[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true}]}`,
		"/scheme/scan": `{"results":[{"marking":"H","span":{"start":0,"end":1},"defaultOutputFormat":"marking","role":"whole","proposedFixes":[],"wrapped":false,` +
			`"validation":{"valid":true,"rendered":"H","inputWasValid":true,` +
			`"notices":[{"conceptId":"H_CTRL","conceptName":"Handling Controlled","type":"warning","text":"controlled","required":true}]}}],` +
			`"limits":{"status":"complete","regionsFound":1}}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", ver)

	proc, err := cx.Scheme.Process(ctx, ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(proc.Result.Notices) != 2 {
		t.Fatalf("len(Process notices) = %d, want 2", len(proc.Result.Notices))
	}
	if !proc.Result.Notices[0].Required || proc.Result.Notices[1].Required {
		t.Errorf("required flags = %v, %v, want true then false",
			proc.Result.Notices[0].Required, proc.Result.Notices[1].Required)
	}
	if got := proc.Result.Notices[0].Type; got != ezclassify.ConceptNoticeTypeWarning {
		t.Errorf("Notices[0].Type = %q, want the warning member", got)
	}

	val, err := cx.Scheme.Validate(ctx, ezclassify.ContextSchemeValidateRequest{Marking: ptr("H")})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	if val.Result.Notices == nil || len(val.Result.Notices) != 0 {
		t.Errorf("Validate notices = %+v, want an empty list when the marking carries none", val.Result.Notices)
	}

	agg, err := cx.Scheme.Aggregate(ctx, ezclassify.ContextSchemeAggregateRequest{Markings: ptr([]string{"L", "H"})})
	if err != nil {
		t.Fatalf("Aggregate: %v", err)
	}
	if len(agg.Result.Notices) != 1 || agg.Result.Notices[0].ConceptID != "H_CTRL" {
		t.Errorf("Aggregate notices = %+v, want the one collected notice", agg.Result.Notices)
	}

	// A scan match carries what validate answers for it, so its notices come along too.
	scan, err := cx.Scheme.Scan(ctx, ezclassify.ContextSchemeScanRequest{Text: "H"})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(scan.Result.Results) != 1 ||
		len(scan.Result.Results[0].Validation.Notices) != 1 {
		t.Errorf("Scan match notices = %+v, want the one notice off the embedded result", scan.Result.Results)
	}
}

func assertPath(t *testing.T, r recordedReq, want string) {
	t.Helper()
	if r.path != want {
		t.Fatalf("path = %q, want %q", r.path, want)
	}
}

func assertNoSchemeID(t *testing.T, r recordedReq) {
	t.Helper()
	if strings.Contains(r.body, "schemeId") || strings.Contains(r.body, "schemeID") {
		t.Fatalf("ctx body should not carry a scheme id, got: %s", r.body)
	}
}

// TestFixDeserializesKeepsAddsRemovesAndRendered pins the Fix shape
// (proposedFixes only): every field is required on the wire, and a fix that
// keeps two concepts, adds another, and removes a fourth decodes each list
// into its own field alongside the rendered marking the fix would produce.
func TestFixDeserializesKeepsAddsRemovesAndRendered(t *testing.T) {
	ctx := context.Background()
	const ver = "1.0.0"
	srv, _ := ctxServer(t, ver, map[string]string{
		"/scheme/process": `{"valid":false,"rendered":"H","inputWasValid":false,` +
			`"proposedFixes":[` +
			`{"message":"add required tag","rendered":"H//A/TAG",` +
			`"keeps":[{"categoryId":"level","conceptId":"H"},{"categoryId":"scope","conceptId":"A"}],` +
			`"adds":[{"categoryId":"tag","conceptId":"TAG"}],` +
			`"removes":[{"categoryId":"level","conceptId":"OLD"}]}` +
			`]}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", ver)

	processed, err := cx.Scheme.Process(ctx, ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	proposed := processed.Result.ProposedFixes
	if len(proposed) != 1 {
		t.Fatalf("ProposedFixes = %+v, want 1 fix", proposed)
	}
	fix := proposed[0]
	if fix.Message != "add required tag" || fix.Rendered != "H//A/TAG" {
		t.Errorf("Fix message/rendered = %q/%q, want %q/%q", fix.Message, fix.Rendered, "add required tag", "H//A/TAG")
	}
	if len(fix.Keeps) != 2 || fix.Keeps[0].ConceptID != "H" || fix.Keeps[1].ConceptID != "A" {
		t.Errorf("Fix.Keeps = %+v, want [level H, scope A]", fix.Keeps)
	}
	if len(fix.Adds) != 1 || fix.Adds[0].ConceptID != "TAG" {
		t.Errorf("Fix.Adds = %+v, want [tag TAG]", fix.Adds)
	}
	if len(fix.Removes) != 1 || fix.Removes[0].ConceptID != "OLD" {
		t.Errorf("Fix.Removes = %+v, want [level OLD]", fix.Removes)
	}
}

// TestChangeDeserializesEachAction pins that appliedFixes decodes as Change,
// with each of the four ChangeAction values carrying the fields its own doc
// promises: 'add' only Add, 'remove' only Remove, 'replace' both, and
// 'reorder' neither (the canonical form is in ProcessResult.rendered).
func TestChangeDeserializesEachAction(t *testing.T) {
	ctx := context.Background()
	const ver = "1.0.0"
	srv, _ := ctxServer(t, ver, map[string]string{
		"/scheme/process": `{"valid":true,"rendered":"H","inputWasValid":true,` +
			`"appliedFixes":[` +
			`{"kind":"rule","ruleId":"r-add","action":"add","message":"add level",` +
			`"adds":[{"categoryId":"level","conceptId":"H"}]},` +
			`{"kind":"rule","ruleId":"r-remove","action":"remove","message":"remove superseded",` +
			`"removes":[{"categoryId":"level","conceptId":"OLD"}]},` +
			`{"kind":"rule","ruleId":"r-replace","action":"replace","message":"replace level",` +
			`"adds":[{"categoryId":"level","conceptId":"H"}],` +
			`"removes":[{"categoryId":"level","conceptId":"OLD"}]},` +
			`{"kind":"rule","ruleId":"r-reorder","action":"reorder","message":"canonical order"}` +
			`]}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", ver)

	processed, err := cx.Scheme.Process(ctx, ezclassify.ContextSchemeProcessRequest{Marking: new("H")})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	changes := processed.Result.AppliedFixes
	if len(changes) != 4 {
		t.Fatalf("AppliedFixes = %+v, want 4 changes", changes)
	}

	add := changes[0]
	if add.Action != ezclassify.ChangeActionAdd || add.Adds == nil || len(*add.Adds) != 1 || add.Removes != nil {
		t.Errorf("add change = %+v, want only Add set", add)
	}

	remove := changes[1]
	if remove.Action != ezclassify.ChangeActionRemove || remove.Removes == nil || len(*remove.Removes) != 1 || remove.Adds != nil {
		t.Errorf("remove change = %+v, want only Remove set", remove)
	}

	replace := changes[2]
	if replace.Action != ezclassify.ChangeActionReplace ||
		replace.Adds == nil || len(*replace.Adds) != 1 ||
		replace.Removes == nil || len(*replace.Removes) != 1 {
		t.Errorf("replace change = %+v, want both Add and Remove set", replace)
	}

	reorder := changes[3]
	if reorder.Action != ezclassify.ChangeActionReorder || reorder.Adds != nil || reorder.Removes != nil {
		t.Errorf("reorder change = %+v, want neither Add nor Remove set", reorder)
	}
}

// TestAuditValidationCarriesFactsRecognitionAndBothVerdicts pins that each
// authored marking an audit judges carries the facts it states, how far
// recognition got with it, and both verdicts: Valid, whether it stands once
// settled, and InputWasValid, whether it was right as the author wrote it. A
// caller that rolls markings up or checks access works from these instead of
// reading each marking again. AppliedFixes explains a false InputWasValid and
// is always sent, so a marking that needed no change decodes an empty list.
func TestAuditValidationCarriesFactsRecognitionAndBothVerdicts(t *testing.T) {
	ctx := context.Background()
	assertion := `{"conceptId":"L_H","categoryId":"level","confidence":"certain","source":"parse"}`
	srv, _ := ctxServer(t, "1.0.0", map[string]string{
		"/document/audit": `{"whole":"h","wholes":[],"unmarkedSpans":[],"proceduralFlags":[],"overallVerdict":"pass",` +
			`"wholeValidation":{"assertions":[` + assertion + `],` +
			`"recognition":{"status":"complete","inputFormat":"marking/banner","role":"whole","scope":"marking","unmatched":[]},` +
			`"valid":true,"inputWasValid":false,"errors":[],"proposedFixes":[],"rendered":"H",` +
			`"appliedFixes":[{"kind":"recognition-case","action":"reorder","message":"Read h as H (case)."}]},` +
			`"parts":[{"marking":"(H)","start":4,"end":7,"unitId":"part-1",` +
			`"validation":{"assertions":[` + assertion + `],` +
			`"recognition":{"status":"complete","inputFormat":"marking/portion","role":"part","scope":"marking","unmatched":[]},` +
			`"valid":true,"inputWasValid":true,"errors":[],"proposedFixes":[],"appliedFixes":[],"rendered":"H"}}]}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", "1.0.0")

	rep, err := cx.Document.Audit(ctx, ezclassify.ContextDocumentAuditRequest{Text: "h\n\n(H) body"})
	if err != nil {
		t.Fatalf("Document.Audit: %v", err)
	}
	whole := rep.Result.WholeValidation
	if whole == nil {
		t.Fatalf("WholeValidation = nil, want a validation")
	}
	if !whole.Valid || whole.InputWasValid {
		t.Errorf("whole verdicts = valid %v, inputWasValid %v, want a marking that stands but was not right as written", whole.Valid, whole.InputWasValid)
	}
	if len(whole.Assertions) != 1 || whole.Assertions[0].ConceptID != "L_H" {
		t.Errorf("whole assertions = %+v, want the one level fact", whole.Assertions)
	}
	if whole.Recognition.InputFormat == nil || *whole.Recognition.InputFormat != "marking/banner" ||
		whole.Recognition.Role == nil || *whole.Recognition.Role != ezclassify.ProcessingRoleWhole {
		t.Errorf("whole recognition = %+v, want the banner view of a whole", whole.Recognition)
	}
	if len(whole.AppliedFixes) != 1 || whole.AppliedFixes[0].Action != ezclassify.ChangeActionReorder {
		t.Errorf("whole appliedFixes = %+v, want the change that explains inputWasValid false", whole.AppliedFixes)
	}

	if len(rep.Result.Parts) != 1 {
		t.Fatalf("parts = %+v, want one", rep.Result.Parts)
	}
	part := rep.Result.Parts[0].Validation
	if !part.Valid || !part.InputWasValid || part.Recognition.Role == nil || *part.Recognition.Role != ezclassify.ProcessingRolePart {
		t.Errorf("part validation = %+v, want a part right as written", part)
	}
	if part.AppliedFixes == nil || len(part.AppliedFixes) != 0 {
		t.Errorf("part appliedFixes = %+v, want an empty list", part.AppliedFixes)
	}
}

// TestAssessmentTellsAnUnwritableFactFromARefusedOutput pins how a caller
// reads Assessment.Unrepresentable, whose entries are either one fact a
// format cannot write or a whole output refused before anything was written.
// The reason selects the concrete type of each entry.
func TestAssessmentTellsAnUnwritableFactFromARefusedOutput(t *testing.T) {
	srv, _ := ctxServer(t, "1.0.0", map[string]string{
		"/scheme/validate": `{"valid":false,"rendered":"","inputWasValid":false,"notices":[],` +
			`"assessment":{"emitted":[],"omitted":[],"collapsed":[],"conflicts":[],"unrepresentable":[` +
			`{"categoryId":"origin","conceptId":"ORIG","reason":"value-lossy","detail":"written without its captured text"},` +
			`{"output":"marking/portion","reason":"unresolved-context"}]}}`,
	})
	cx := ezclassify.Connect(srv.URL, "c", "1.0.0")
	read, err := cx.Scheme.Validate(context.Background(), ezclassify.ContextSchemeValidateRequest{Marking: ptr("H")})
	if err != nil {
		t.Fatalf("Validate: %v", err)
	}
	entries := read.Result.Assessment.Unrepresentable
	if len(entries) != 2 {
		t.Fatalf("unrepresentable = %d entries, want 2", len(entries))
	}

	factValue, err := entries[0].ValueByDiscriminator()
	fact, ok := factValue.(ezclassify.UnrepresentableFact)
	if err != nil || !ok || fact.CategoryID != "origin" || fact.ConceptID != "ORIG" || fact.Reason != ezclassify.UnrepresentableFactReasonValueLossy || !fact.Reason.Valid() {
		t.Errorf("first entry = %+v, %v, want ORIG written lossily", factValue, err)
	}
	outputValue, err := entries[1].ValueByDiscriminator()
	output, ok := outputValue.(ezclassify.UnrepresentableOutput)
	if err != nil || !ok || output.Output != "marking/portion" || output.Reason != ezclassify.UnrepresentableOutputReasonUnresolvedContext || !output.Reason.Valid() {
		t.Errorf("second entry = %+v, %v, want the portion output refused", outputValue, err)
	}
}

// A selection that chose a different candidate and an explicit omission
// have distinct dispositions.
func TestCrosswalkOutcomeTellsALostCandidateFromAnOmit(t *testing.T) {
	corpus, err := loadWireCorpus("spec")
	if err != nil {
		t.Fatal(err)
	}
	var result ezclassify.ContextCrosswalkTranslationResult
	for _, recorded := range corpus.Cases {
		if recorded.ID == "ctx-crosswalk-translate.not-selected" {
			if err := json.Unmarshal(recorded.Response.Body, &result); err != nil {
				t.Fatal(err)
			}
		}
	}
	completed, err := result.Result.AsCrosswalkCompletedTranslationResult()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, outcome := range completed.Outcomes {
		disposition, err := outcome.Disposition.AsCrosswalkDisposition()
		if err != nil {
			t.Fatalf("outcome %v: %v", outcome.MappingID, err)
		}
		got[*outcome.MappingID] = string(disposition)
	}
	if got["sensitive"] != "carry" || got["handling:open-export"] != "not-selected" {
		t.Fatalf("dispositions = %v, want the winner carried and the loser not-selected", got)
	}
}

// Describe is the audit-trail read: the Context's description with each
// component's declared version beside the one that answered, crosswalks
// included. It always goes to the server and records the resolved version.
func TestDescribeReturnsCrosswalksWithDeclaredAndResolvedVersions(t *testing.T) {
	description := fixtureAs[ezclassify.ContextDescription](`{
		"id":"c","version":"1.0.4",
		"scheme":{"id":"s","version":"latest","resolvedVersion":"1.0.0"},
		"crosswalks":[{"id":"s-to-t","version":"latest","resolvedVersion":"2.1.0"}],
		"schemes":[{"id":"s","version":"1.0.0","selector":"s","roles":["primary","crosswalk-source"]}]
	}`)
	var calls atomic.Int32
	var gotPath, gotMethod string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		gotPath, gotMethod = r.URL.Path, r.Method
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-EzClassify-Resolved-Version", "1.0.4")
		_, _ = io.WriteString(w, description)
	}))
	t.Cleanup(srv.Close)
	cx := ezclassify.Connect(srv.URL, "c", "latest")

	for i := 0; i < 2; i++ {
		got, err := cx.Describe(context.Background())
		if err != nil {
			t.Fatalf("Describe: %v", err)
		}
		if got.ID != "c" || got.Version != "1.0.4" || got.Scheme.ResolvedVersion != "1.0.0" {
			t.Fatalf("description = %+v", got)
		}
		if got.Crosswalks == nil || len(*got.Crosswalks) != 1 {
			t.Fatalf("Crosswalks = %v, want the one declared crosswalk", got.Crosswalks)
		}
		if crosswalk := (*got.Crosswalks)[0]; crosswalk.ID != "s-to-t" || crosswalk.Version != "latest" || crosswalk.ResolvedVersion != "2.1.0" {
			t.Fatalf("crosswalk = %+v, want declared latest beside resolved 2.1.0", crosswalk)
		}
	}
	if gotMethod != http.MethodGet || gotPath != "/v1/ctx/c/latest" {
		t.Fatalf("Describe sent %s %s, want GET /v1/ctx/c/latest", gotMethod, gotPath)
	}
	if calls.Load() != 1 {
		t.Fatalf("Describe used %d wire requests for two calls, want the second answered from the held description", calls.Load())
	}
	if cx.ResolvedVersion() != "1.0.4" {
		t.Fatalf("ResolvedVersion() = %q, want the version Describe observed", cx.ResolvedVersion())
	}
}

func TestDescribeOmitsCrosswalksWhenNoneAreDeclared(t *testing.T) {
	srv, _ := ctxServer(t, "1.0.0", map[string]string{
		"/v1/ctx/c/1.0.0": fixtureAs[ezclassify.ContextDescription](`{"id":"c","version":"1.0.0"}`),
	})
	got, err := ezclassify.Connect(srv.URL, "c", "1.0.0").Describe(context.Background())
	if err != nil || got.Crosswalks != nil {
		t.Fatalf("Describe = %+v, %v; want no Crosswalks", got, err)
	}
}

func TestDescribeFailuresCarryTheirOperation(t *testing.T) {
	missing := httptest.NewServer(stubStatus(http.StatusNotFound, `{"code":"NOT_FOUND","message":"Context not found.","detail":{"resource":{"kind":"context","id":"missing-context"}}}`))
	t.Cleanup(missing.Close)
	_, err := ezclassify.Connect(missing.URL, "gone", "1.0.0").Describe(context.Background())
	var notFound *ezclassify.ContextNotFoundError
	if !errors.As(err, &notFound) || notFound.APIError.Op != "describe context" {
		t.Fatalf("Describe on 404 = %T(%v), want *ContextNotFoundError for describe context", err, err)
	}

	partial := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"c","version":"1.0.0"}`)
	}))
	t.Cleanup(partial.Close)
	_, err = ezclassify.Connect(partial.URL, "c", "1.0.0").Describe(context.Background())
	var malformed *ezclassify.MalformedResponseError
	if !errors.As(err, &malformed) || malformed.Op != "describe context" || malformed.Member != "/scheme" {
		t.Fatalf("Describe on a description without a scheme = %T(%v), want a *MalformedResponseError at /scheme", err, err)
	}
}

func TestUnreadMarksPreserveEvaluationStateAndFixIdentity(t *testing.T) {
	const response = `{"results":[],"unmarked":[],"unread":[
 {"text":"A","span":{"start":0,"end":1},"inner":"A","leading":true,"errors":[],"proposedFixes":[]},
 {"text":"B","span":{"start":2,"end":3},"inner":"B","leading":false,"errors":[{"id":"e1","kind":"unmatched-token","message":"Unread token"}],
 "proposedFixes":[{"rendered":"H","resolves":["e1"],"message":"Choose H","keeps":[],"adds":[],"removes":[]}]},
 {"text":"C","span":{"start":4,"end":5},"inner":"C","leading":false,"proposedFixes":[]}],
 "limits":{"status":"resource-limit","regionsFound":3}}`
	srv, _ := ctxServer(t, "1.0.0", map[string]string{"/scheme/scan": response})
	scan, err := ezclassify.Connect(srv.URL, "ctx", "1.0.0").Scheme.Scan(context.Background(), ezclassify.ContextSchemeScanRequest{Text: "A B C"})
	if err != nil {
		t.Fatal(err)
	}
	marks := scan.Result.Unread
	if len(marks) != 3 || marks[0].Errors == nil || len(*marks[0].Errors) != 0 || marks[2].Errors != nil || len(marks[2].ProposedFixes) != 0 {
		t.Fatalf("evaluation states = %+v", marks)
	}
	if marks[1].Errors == nil || len(*marks[1].Errors) != 1 || len(marks[1].ProposedFixes) != 1 || len(marks[1].ProposedFixes[0].Resolves) != 1 || marks[1].ProposedFixes[0].Resolves[0] != (*marks[1].Errors)[0].ID {
		t.Fatalf("fix attribution = %+v", marks[1])
	}
}
