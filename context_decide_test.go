package ezclassify_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/ezclassify/sdk-go"
)

const decideRoute = "/v1/ctx/records/1.0.0/document/decision"

var decideRequest = ezclassify.ContextDocumentDecisionRequest{
	Text:         "OPEN\nThis paragraph is sensitive.",
	DocumentDate: ptr("2026-12-05"),
	Actor:        ezclassify.GuideActor{ID: "reviewer-1", Name: "A. Reviewer"},
	Determination: ezclassify.GuideFindingDetermination{
		FindingID: "sha256:" + "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
		Decision:  ezclassify.GuideFindingDecisionAccepted,
		Reason:    ptr("Matches the guide"),
	},
}

// decideSuccess returns the corpus's recorded decision answer.
func decideSuccess(t *testing.T) map[string]any {
	t.Helper()
	corpus, err := loadWireCorpus("spec")
	if err != nil {
		t.Fatal(err)
	}
	for _, recorded := range corpus.Cases {
		if recorded.ID != "ctx-document-decision.accepted" {
			continue
		}
		var envelope map[string]any
		if err := json.Unmarshal(recorded.Response.Body, &envelope); err != nil {
			t.Fatal(err)
		}
		return envelope
	}
	t.Fatal("corpus has no ctx-document-decision.accepted case")
	return nil
}

// decideServer answers every decision with answer and counts what it received.
func decideServer(t *testing.T, answer any) (*httptest.Server, func() []recordedReq) {
	t.Helper()
	return decideServerStatus(t, http.StatusOK, answer)
}

// decideServerStatus answers every decision with status and answer.
func decideServerStatus(t *testing.T, status int, answer any) (*httptest.Server, func() []recordedReq) {
	t.Helper()
	var mu sync.Mutex
	var received []recordedReq
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, recordedReq{method: r.Method, path: r.URL.Path, body: string(body)})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-EzClassify-Resolved-Version", "1.0.0")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []recordedReq {
		mu.Lock()
		defer mu.Unlock()
		return append([]recordedReq(nil), received...)
	}
}

func TestDecideSendsTheDecisionEveryTimeAndReturnsTheRecord(t *testing.T) {
	srv, received := decideServer(t, decideSuccess(t))
	cx := ezclassify.Connect(srv.URL, "records", "1.0.0")

	for call := 0; call < 2; call++ {
		result, err := cx.Document.Decide(context.Background(), decideRequest)
		if err != nil {
			t.Fatalf("call %d: %v", call, err)
		}
		if result.Result.Record.Actor.Name != "A. Reviewer" || result.Result.Record.Decision != ezclassify.GuideFindingDecisionAccepted {
			t.Fatalf("call %d: result = %+v", call, result.Result.Record)
		}
	}

	sent := received()
	if len(sent) != 2 {
		t.Fatalf("server received %d decisions for 2 calls, want 2: a recorded decision is never answered from memory", len(sent))
	}
	if sent[0].method != http.MethodPost || sent[0].path != decideRoute {
		t.Fatalf("sent %s %s, want POST %s", sent[0].method, sent[0].path, decideRoute)
	}
	var body map[string]any
	if err := json.Unmarshal([]byte(sent[0].body), &body); err != nil {
		t.Fatal(err)
	}
	actor, _ := body["actor"].(map[string]any)
	decision, _ := body["determination"].(map[string]any)
	if actor["id"] != "reviewer-1" || decision["findingId"] != decideRequest.Determination.FindingID || body["documentDate"] != "2026-12-05" {
		t.Fatalf("request body = %s", sent[0].body)
	}
}

func TestDecideIsNotSentAgainAfterATransportFailure(t *testing.T) {
	var mu sync.Mutex
	attempts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		attempts++
		mu.Unlock()
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	}))
	t.Cleanup(srv.Close)

	cx := ezclassify.Connect(srv.URL, "records", "1.0.0")
	if _, err := cx.Document.Decide(context.Background(), decideRequest); err == nil {
		t.Fatal("Decide succeeded although the connection dropped before an answer")
	}
	mu.Lock()
	defer mu.Unlock()
	if attempts != 1 {
		t.Fatalf("server received the decision %d times, want exactly once", attempts)
	}
}

func TestDecideRefusesTextThatCannotBeSerialized(t *testing.T) {
	srv, received := decideServer(t, decideSuccess(t))
	request := decideRequest
	request.Text = string([]byte{0xff})
	_, err := ezclassify.Connect(srv.URL, "records", "1.0.0").Document.Decide(context.Background(), request)
	var invalid *ezclassify.InvalidInputError
	if !errors.As(err, &invalid) || invalid.Detail == nil || invalid.Detail.Reason == nil || *invalid.Detail.Reason != "invalid-unicode" {
		t.Fatalf("error = %v, want InvalidInputError with detail invalid-unicode", err)
	}
	if sent := received(); len(sent) != 0 {
		t.Fatalf("an unserializable decision reached the server %d times", len(sent))
	}
}

func TestDecideSendsInputsAsGivenAndSurfacesTheRuntimesRefusal(t *testing.T) {
	for _, detail := range []string{"invalid-actor", "invalid-document-date", "invalid-reason"} {
		t.Run(detail, func(t *testing.T) {
			srv, received := decideServerStatus(t, http.StatusBadRequest, map[string]any{"code": "INVALID_INPUT", "detail": map[string]any{"reason": detail}, "message": "Invalid input."})
			request := decideRequest
			request.Actor = ezclassify.GuideActor{ID: "  ", Name: "A.\nReviewer"}
			request.DocumentDate = ptr("12/05/2026")
			request.Determination.Reason = ptr("")
			_, err := ezclassify.Connect(srv.URL, "records", "1.0.0").Document.Decide(context.Background(), request)
			var invalid *ezclassify.InvalidInputError
			if !errors.As(err, &invalid) || invalid.Detail == nil || invalid.Detail.Reason == nil || *invalid.Detail.Reason != detail {
				t.Fatalf("error = %v, want InvalidInputError with detail %s", err, detail)
			}
			sent := received()
			if len(sent) != 1 {
				t.Fatalf("server received %d requests, want 1", len(sent))
			}
			var body map[string]any
			if err := json.Unmarshal([]byte(sent[0].body), &body); err != nil {
				t.Fatal(err)
			}
			actor, _ := body["actor"].(map[string]any)
			determination, _ := body["determination"].(map[string]any)
			if actor["id"] != "  " || actor["name"] != "A.\nReviewer" || body["documentDate"] != "12/05/2026" || determination["reason"] != "" {
				t.Fatalf("request body = %s, want the inputs as given", sent[0].body)
			}
		})
	}
}

func TestDecideDecodesARecordedDecisionAsRecorded(t *testing.T) {
	answer := decideSuccess(t)
	answer["result"].(map[string]any)["recorded"] = true
	srv, _ := decideServer(t, answer)
	result, err := ezclassify.Connect(srv.URL, "records", "1.0.0").Document.Decide(context.Background(), decideRequest)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Result.Recorded {
		t.Fatal("a decision the runtime recorded decodes as not recorded")
	}
}
