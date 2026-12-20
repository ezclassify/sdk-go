package ezclassify

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/ezclassify/sdk-go/internal/api"
)

// resolvedVersionHeader carries the concrete version the rest-api resolved a
// context request to, even when the caller asked for "latest" or left the
// version to the Context token.
const resolvedVersionHeader = "X-EzClassify-Resolved-Version"

// resolvedCompositionHeader names the resolved composition that produced an
// answer. It is opaque: the handle compares it for equality and nothing else.
const resolvedCompositionHeader = "X-EzClassify-Resolved-Composition"

// latestVersion is the version segment that asks for the newest version the
// caller may see: the Context token's default version under a token,
// otherwise the newest published version of the context.
const latestVersion = "latest"

// EzClassifyContext is a handle bound to one named, versioned EzClassify Context.
// It is named EzClassifyContext rather than Context so it never shadows
// [context.Context] in caller code.
// Every operation routes through /v1/ctx/{contextID}/{version}/*, or
// /v1/ctx/{contextID}/* when the Context token chooses the version. The path
// selects the composed bundle (scheme + layers + guides + access policy), so
// request bodies carry payload only.
//
// Reach operations through the Scheme, Guide, Access, Document, and Crosswalk groups:
//
//	cx := ezclassify.Connect("http://localhost:3000", "my-ctx", "1.0")
//	res, err := cx.Scheme.Process(ctx, ezclassify.ContextSchemeProcessRequest{Marking: new("MARKING")})
//
// Scheme addresses the Context's primary scheme. A Context that holds more
// than one scheme, such as the source and target of a crosswalk, reaches each
// other scheme by its key through Schemes:
//
//	other := cx.Schemes.Get("other-key")
//	res, err = other.Process(ctx, ezclassify.ContextSchemeProcessRequest{Marking: new("MARKING")})
//
// An EzClassifyContext is safe for concurrent use.
//
// Repeated identical calls to the cacheable operations are answered from a cache
// owned by the handle, and concurrent identical calls share one request. The
// Context description and the six scheme resource reads (Summary, Concepts,
// Categories, Formats, Scopes and LabelPresets) are read once and then held as
// connection state. Every call returns its own result: changing a returned
// value never affects another caller or a later read. A 200 response that
// omits a member the contract requires is returned as a
// [MalformedResponseError] and is never cached. See the README's Caching
// section for the full behavior.
type EzClassifyContext struct {
	client *Client
	id     string
	// version is the binding: a concrete version, "latest", or empty when the
	// Context token chooses the version.
	version string
	// segment is the version path segment handed to the generated client, and
	// editors the request editors every operation request goes through. A
	// token-defaulted binding sends "latest" through an editor that removes the
	// segment, since the generated paths always carry one.
	segment string
	editors []api.RequestEditorFn

	mu              sync.RWMutex
	resolvedVersion string
	composition     string
	// cache holds operation results; held holds connection state, the
	// description and the scheme resource reads, which ClearCache leaves alone.
	cache *responseCache
	held  *responseCache

	// Scheme groups marking-scheme operations for the bound context's primary
	// scheme.
	Scheme *ContextScheme
	// Schemes gets the view of any scheme the bound context holds, by its key.
	Schemes *ContextSchemes
	// Guide groups guide operations for the bound context.
	Guide *ContextGuide
	// Access groups access-control operations for the bound context.
	Access *ContextAccess
	// Document groups document-level operations for the bound context.
	Document *ContextDocument
	// Crosswalk groups crosswalk operations for the bound context.
	Crosswalk *ContextCrosswalk
}

// Connect returns an [EzClassifyContext] bound to contextID at the given version.
//
// A concrete version pins the binding, and its cached results never expire by
// time. "latest" asks for the newest version the caller may see: the Context
// token's default version when the client sends one, otherwise the newest
// published. An empty version leaves the version segment out of operation
// requests, so the Context token alone chooses the version. Both of those
// bindings are unpinned, so their cached results expire. The concrete version
// each call resolves to is reported by [EzClassifyContext.ResolvedVersion].
//
// Connect performs no I/O; it only constructs the handle. Use
// [EzClassifyContext.Resolve] to validate the binding against the server
// before the first operation. An empty contextID is a programmer error, so
// Connect panics rather than deferring the failure into the first operation.
func Connect(baseURL, contextID, version string) *EzClassifyContext {
	return ConnectWith(New(baseURL), contextID, version)
}

// ConnectWith is like [Connect] but reuses an existing [Client] (and its HTTP
// transport, timeout, and auth middleware) instead of constructing a new one.
//
// A nil client or an empty contextID is a programmer error, so ConnectWith
// panics rather than deferring the failure into the first operation.
func ConnectWith(client *Client, contextID, version string) *EzClassifyContext {
	if client == nil {
		panic("ezclassify: client must not be nil")
	}
	if contextID == "" {
		panic("ezclassify: context id must not be empty")
	}
	cx := &EzClassifyContext{
		client:  client,
		id:      contextID,
		version: version,
		segment: version,
		cache:   newResponseCache(defaultResponseCacheEntries),
		// Held state is bounded by the schemes the Context holds, since only a
		// successful read is held, so it takes no entry cap.
		held: newResponseCache(math.MaxInt),
	}
	if version == "" {
		cx.segment = latestVersion
		cx.editors = []api.RequestEditorFn{omitVersionSegment(contextID)}
	}
	cx.Scheme = &ContextScheme{cx: cx}
	cx.Schemes = &ContextSchemes{cx: cx}
	cx.Guide = &ContextGuide{cx}
	cx.Access = &ContextAccess{cx}
	cx.Document = &ContextDocument{cx}
	cx.Crosswalk = &ContextCrosswalk{cx}
	return cx
}

// omitVersionSegment removes the "latest" segment that follows the Context id
// in an operation path, which the runtime reads as leaving the version to the
// Context token.
func omitVersionSegment(contextID string) api.RequestEditorFn {
	return func(_ context.Context, req *http.Request) error {
		req.URL.Path = strings.Replace(req.URL.Path, "/ctx/"+contextID+"/"+latestVersion+"/", "/ctx/"+contextID+"/", 1)
		if req.URL.RawPath != "" {
			escaped := url.PathEscape(contextID)
			req.URL.RawPath = strings.Replace(req.URL.RawPath, "/ctx/"+escaped+"/"+latestVersion+"/", "/ctx/"+escaped+"/", 1)
		}
		return nil
	}
}

// ID returns the context identifier this handle is bound to.
func (cx *EzClassifyContext) ID() string { return cx.id }

// Version returns the version the handle is bound to: a concrete version,
// "latest", or empty when the Context token chooses the version.
func (cx *EzClassifyContext) Version() string { return cx.version }

// pinned reports whether the binding names a concrete version.
func (cx *EzClassifyContext) pinned() bool {
	return cx.version != "" && cx.version != latestVersion
}

// ResolvedVersion returns the concrete version the rest-api last resolved this
// context to, read from the X-EzClassify-Resolved-Version response header. It
// is empty until the first context operation (or [EzClassifyContext.Resolve]) completes.
func (cx *EzClassifyContext) ResolvedVersion() string {
	cx.mu.RLock()
	defer cx.mu.RUnlock()
	return cx.resolvedVersion
}

// ClearCache removes this Context handle's cached operation results, so the
// next call of each goes to the server. It keeps the connection state: the
// held description and scheme resource reads stay, and so does the last
// resolved version.
//
// The handle also clears itself. When the server answers 401 or its constant
// denial-shaped 404, it drops its cached operation results. When an answer,
// a success or an error, names a different resolved composition than the one
// the handle recorded, it drops its cached results and its connection state,
// and reads each again the next time it is needed. A successful answer that
// reported the move is kept under the new composition; nothing is kept from
// any other answer that was in flight across it.
func (cx *EzClassifyContext) ClearCache() { cx.cache.clear() }

// Resolve connects the handle: it reads the Context description, holds it, and
// populates [EzClassifyContext.ResolvedVersion]. It sends at most that one
// request, and none once the description is held. Calling it is optional;
// operations read the description themselves when they need it.
func (cx *EzClassifyContext) Resolve(ctx context.Context) error {
	_, err := cx.describe(ctx, "resolve context")
	return err
}

// Describe returns the Context's description: the scheme, guides, access policy
// and crosswalks it composes, each with the version it declares and the
// concrete version that answered, plus every scheme it holds with the selector
// that addresses it. Crosswalks is nil when the Context declares none.
//
// Read it for an audit trail: it records exactly which artifact versions the
// binding resolved to. The first call reads it from the server and later calls
// answer from the held copy without a request, until an answer names a
// different resolved composition; then the next call reads it again.
func (cx *EzClassifyContext) Describe(ctx context.Context) (*ContextDescription, error) {
	return cx.describe(ctx, "describe context")
}

// describe reads and holds the description; op names the caller in errors. An
// unpinned or token-defaulted binding reads it at "latest", since without a
// version segment its URL is the version list.
func (cx *EzClassifyContext) describe(ctx context.Context, op string) (*ContextDescription, error) {
	value, err := cx.held.load(ctx, "context.describe", 0, true, func(shared context.Context) (any, filing, error) {
		var body []byte
		_, move, err := doObserving(cx, shared, op, func(wireCtx context.Context) (callResult[ContextDescription], error) {
			r, err := cx.client.wire.CtxDescribeWithResponse(wireCtx, cx.id, cx.segment, nil)
			if err != nil {
				return callResult[ContextDescription]{}, fmt.Errorf("ezclassify: %s %q: %w", op, cx.id, err)
			}
			body = r.Body
			return callResult[ContextDescription]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
		})
		return body, move.filing(err == nil, heldGeneration), err
	})
	if err != nil {
		return nil, err
	}
	return decodeHeld[ContextDescription](op, value)
}

// decodeHeld gives each caller its own copy of a held or cached answer.
func decodeHeld[T any](op string, value any) (*T, error) {
	var result T
	if err := json.Unmarshal(value.([]byte), &result); err != nil {
		return nil, fmt.Errorf("ezclassify: %s: %w", op, err)
	}
	return &result, nil
}

// resourceVersion is the concrete version a scheme resource read is issued at:
// the binding's own when it is pinned, otherwise the version of the held
// description, read first when none is held. A resource read never goes to
// "latest", so held resources always name the composition they came from.
func (cx *EzClassifyContext) resourceVersion(ctx context.Context) (string, error) {
	if cx.pinned() {
		return cx.version, nil
	}
	description, err := cx.describe(ctx, "describe context")
	if err != nil {
		return "", err
	}
	return description.Version, nil
}

// observe records what a response says about the binding: the resolved
// version, and the resolved composition, which every response carries once the
// runtime has resolved the Context, success or error alike. An answer naming a
// composition other than the recorded one moves the binding, even back to one
// it held before: this binding's cached results and connection state are
// dropped at once, and the response that noticed it is still delivered. The
// move it returns names the generations that move began, which only that
// answer is installed in; it is nil when the answer moved nothing.
func (cx *EzClassifyContext) observe(resp *http.Response) *compositionMove {
	if resp == nil {
		return nil
	}
	version := resp.Header.Get(resolvedVersionHeader)
	composition := resp.Header.Get(resolvedCompositionHeader)
	cx.mu.Lock()
	defer cx.mu.Unlock()
	if version != "" {
		cx.resolvedVersion = version
	}
	moved := composition != "" && cx.composition != "" && composition != cx.composition
	if composition != "" {
		cx.composition = composition
	}
	if !moved {
		return nil
	}
	// Clearing under the lock orders concurrent moves, so the generations the
	// last recorded move began are the current ones.
	return &compositionMove{cache: cx.cache.clear(), held: cx.held.clear()}
}

// compositionMove names the generations a composition move began in the
// handle's operation cache and its connection state.
type compositionMove struct{ cache, held uint64 }

// filing says where an answer goes in the cache or held state whose current
// generation is picked by generation. An answer that reported a move belongs
// to the generation its move began; every other answer to the one its request
// was sent in.
func (m *compositionMove) filing(install bool, generation func(*compositionMove) uint64) filing {
	if !install {
		return fileNothing
	}
	if m == nil {
		return fileInPlace
	}
	return filing{install: true, generation: generation(m)}
}

func cacheGeneration(m *compositionMove) uint64 { return m.cache }
func heldGeneration(m *compositionMove) uint64  { return m.held }

// APIError is returned by context operations and [Client.Ping] when the
// rest-api responds with a non-2xx status. It carries the failed operation,
// the HTTP status code, and the raw response body, so callers can branch on
// status and read the API's error payload programmatically instead of
// parsing the message:
//
//	var apiErr *ezclassify.APIError
//	if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusTooManyRequests {
//	    // the rate limiter answers ahead of every route; apiErr.RetryAfter is
//	    // how long it asks you to wait
//	}
//
// Use errors.As for a classified refusal such as [InvalidInputError],
// [WorkLimitError], [ContextNotFoundError] or [GuideNotFoundError]. A
// success that breaks the contract returns [MalformedResponseError].
type APIError struct {
	// Op names the SDK operation that failed, e.g. "scheme.process" or
	// "resolve context".
	Op string
	// StatusCode is the HTTP status the rest-api returned.
	StatusCode int
	// RequestID is the X-Request-Id response header when supplied.
	RequestID string
	// Body is the raw response body, normally the rest-api's JSON error
	// payload.
	Body []byte
	// Response is the decoded structured error body when the server returned a
	// conforming JSON error response. It is nil for non-JSON or malformed bodies.
	Response *ErrorResponse
	// RetryAfter is how long a 429 or 503 response asks the caller to wait
	// before sending the request again, read from the Retry-After header and,
	// on a 429 without the header, from the body's retryAfter. It is zero on
	// every other status and when the response states no usable wait. The
	// client never sleeps or retries on its own; the caller chooses whether to
	// wait, and should bound that wait, since the value comes from the server.
	RetryAfter time.Duration
}

// Error formats the failure as
// "ezclassify: <op>: rest-api returned <status>: <body>". A redirect status
// reads as a redirect the client does not follow.
func (e *APIError) Error() string {
	if e.StatusCode >= 300 && e.StatusCode < 400 {
		return fmt.Sprintf("ezclassify: %s: rest-api answered %d, a redirect the client does not follow; use the runtime's final address as the base URL", e.Op, e.StatusCode)
	}
	return fmt.Sprintf("ezclassify: %s: rest-api returned %d: %s", e.Op, e.StatusCode, e.Body)
}

// ContextNotFoundError reports a Context that is missing or hidden from the caller.
// Use errors.As to inspect the underlying [APIError].
type ContextNotFoundError struct {
	// ContextID is the identifier that was not found.
	ContextID string
	// APIError carries the underlying HTTP failure: the operation, the 404
	// status, and the raw response body.
	APIError *APIError
}

// InvalidInputError reports INVALID_INPUT. Local checks reject malformed
// Unicode and conflicting sources before sending a request. In those cases
// APIError is nil and Detail identifies the reason.
type InvalidInputError struct {
	// Op names the SDK operation whose input was refused.
	Op string
	// Detail identifies the reason and location, when supplied.
	Detail *ErrorDetail
	// APIError carries the server's 400, or nil for a client-side refusal.
	APIError *APIError
}

// Error describes the refusal without including the submitted content.
func (e *InvalidInputError) Error() string {
	if e.Detail != nil && e.Detail.Reason != nil {
		return fmt.Sprintf("ezclassify: %s: invalid input: %s", e.Op, *e.Detail.Reason)
	}
	return fmt.Sprintf("ezclassify: %s: invalid input", e.Op)
}

// Unwrap returns the server's [APIError], or nil when the client refused the
// input before sending it.
func (e *InvalidInputError) Unwrap() error { return unwrapAPIError(e.APIError) }

// Error names the context that the server did not find.
func (e *ContextNotFoundError) Error() string {
	return fmt.Sprintf("ezclassify: context %q not found", e.ContextID)
}

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *ContextNotFoundError) Unwrap() error {
	// Return an untyped nil when unset: a typed-nil *APIError inside the error
	// interface would satisfy errors.As and then panic in Error().
	if e.APIError == nil {
		return nil
	}
	return e.APIError
}

// headerOf returns the response headers, or none when there is no response.
func headerOf(resp *http.Response) http.Header {
	if resp == nil {
		return nil
	}
	return resp.Header
}

func (cx *EzClassifyContext) ctxError(op string, status int, header http.Header, body []byte) error {
	// A 2xx can reach here when the generated parser produced no typed value
	// (for example a 200 with an unexpected Content-Type leaves JSON200 nil
	// without an error). That is a decode failure, not an API failure: the
	// APIError contract covers non-2xx responses only.
	if status >= 200 && status < 300 {
		return &MalformedResponseError{Op: op, StatusCode: status}
	}
	apiErr := newAPIError(op, status, header, body)
	if status == http.StatusNotFound && (refusesCallerIdentity(status, body) || missingResource(apiErr, "context")) {
		return &ContextNotFoundError{ContextID: cx.id, APIError: apiErr}
	}
	return classifyAPIError(apiErr)
}

// callResult is the slice of a generated *...HTTP response that the context
// operations care about, extracted at the call site. The per-call closures own
// the concrete wrapper struct (CtxSchemeProcessHTTP, ...); generics cannot read
// a struct field off a type parameter, so the closure hands the pieces back.
type callResult[T any] struct {
	val        *T
	httpResp   *http.Response
	statusCode int
	body       []byte
}

// do centralizes the capture/nil-check/ctxError chokepoint shared by every
// schema-backed context operation. The closure performs the request with the
// context it is handed and returns the extracted pieces (the typed JSON200
// pointer, the HTTP response, the status code, and the raw body). do then
// records the resolved version, and routes a nil typed value through ctxError:
// an APIError for a non-2xx status, a MalformedResponseError for a 2xx with no
// typed value. A 2xx body the generated decoder refused, and one that lacks a
// member the contract requires, are MalformedResponseErrors too.
//
// A single marking-policy change (new error type, capture behavior, logging)
// touches this one function rather than every method body.
func do[T any](cx *EzClassifyContext, ctx context.Context, op string, call func(context.Context) (callResult[T], error)) (*T, error) {
	val, _, err := doObserving(cx, ctx, op, call)
	return val, err
}

// doObserving is [do] that also returns the composition move the answer
// reported, nil when it reported none, so a cached or held read can file it.
func doObserving[T any](cx *EzClassifyContext, ctx context.Context, op string, call func(context.Context) (callResult[T], error)) (*T, *compositionMove, error) {
	wireCtx, status := withResponseStatus(ctx)
	r, err := call(wireCtx)
	if err != nil {
		return nil, nil, decodeFailure(op, status, err)
	}
	move := cx.observe(r.httpResp)
	if r.val == nil {
		if refusesCallerIdentity(r.statusCode, r.body) {
			cx.cache.clear()
		}
		return nil, move, cx.ctxError(op, r.statusCode, headerOf(r.httpResp), r.body)
	}
	if err := requireMembers[T](op, r.statusCode, r.body); err != nil {
		return nil, move, err
	}
	return r.val, move, nil
}

// refusesCallerIdentity recognizes the constant denial and authenticated
// requests whose credentials have expired. Missing resources name their kind.
func refusesCallerIdentity(status int, body []byte) bool {
	switch status {
	case http.StatusUnauthorized:
		return true
	case http.StatusNotFound:
		var fields map[string]any
		return json.Unmarshal(body, &fields) == nil && len(fields) == 2 && fields["code"] == "NOT_FOUND" && fields["message"] == "Not found."
	}
	return false
}

// contextResult returns the members of a Context envelope's result object, or
// false when the body is not an envelope that names its resolution and carries
// a result object.
func contextResult(body []byte) (map[string]json.RawMessage, bool) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(body, &fields); err != nil {
		return nil, false
	}
	var resolution map[string]json.RawMessage
	if json.Unmarshal(fields["resolution"], &resolution) != nil ||
		resolution["contextId"] == nil || resolution["resolvedVersion"] == nil {
		return nil, false
	}
	var result map[string]json.RawMessage
	if json.Unmarshal(fields["result"], &result) != nil || result == nil {
		return nil, false
	}
	return result, true
}

// answersEveryCategory reports whether a suggest-for-categories body holds a
// result object for each requested category. That answer is the map itself, so
// a request naming no category is answered by an empty map, and that is a
// complete answer too.
func answersEveryCategory(categoryIDs []string) func([]byte) bool {
	return func(body []byte) bool {
		byCategory, ok := contextResult(body)
		if !ok {
			return false
		}
		for _, id := range categoryIDs {
			var entry map[string]json.RawMessage
			if json.Unmarshal(byCategory[id], &entry) != nil || entry == nil {
				return false
			}
		}
		return true
	}
}

// cachedDo runs a cached Context operation. A response that fails [do]'s check
// for required members is an error, so it is never filed.
func cachedDo[T any](cx *EzClassifyContext, ctx context.Context, op string, body any, call func(context.Context) (callResult[T], error)) (*T, error) {
	return cachedDoAccepting(cx, ctx, op, "", body, acceptEveryAnswer, call)
}

// cachedSchemeDo is [cachedDo] for an operation of a scheme view, filed under
// the view's scheme.
func cachedSchemeDo[T any](s *ContextScheme, ctx context.Context, op string, body any, call func(context.Context) (callResult[T], error)) (*T, error) {
	return cachedDoAccepting(s.cx, ctx, op, s.cacheScope(), body, acceptEveryAnswer, call)
}

// acceptEveryAnswer files every well-formed answer.
func acceptEveryAnswer([]byte) bool { return true }

// cachedDoAccepting is [cachedDo] for an operation that decides for itself
// which well-formed answers are complete enough to file. The key is the
// operation, the binding, the scope (the scheme a view addresses, empty for
// everything else) and the whole request body, so every input that changes the
// answer is part of it.
//
// The cache holds the validated response bytes, not the decoded value. Every
// caller, including the ones that joined an in-flight request, decodes its own
// *T, so nothing a caller does to its result reaches another caller or a later
// cached read.
func cachedDoAccepting[T any](cx *EzClassifyContext, ctx context.Context, op, scope string, body any, cacheable func([]byte) bool, call func(context.Context) (callResult[T], error)) (*T, error) {
	if cx.client.cacheConfig.disableResponseCache {
		return do(cx, ctx, op, call)
	}
	serialized, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("ezclassify: %s cache key: %w", op, err)
	}
	ttl := unpinnedTTL(op)
	key := op + "|ctx:" + cx.id + "@" + cx.version + scope + "|" + string(serialized)
	value, err := cx.cache.load(ctx, key, ttl, cx.pinned(), func(shared context.Context) (any, filing, error) {
		var responseBody []byte
		_, move, callErr := doObserving(cx, shared, op, func(wireCtx context.Context) (callResult[T], error) {
			response, requestErr := call(wireCtx)
			responseBody = response.body
			return response, requestErr
		})
		if callErr != nil {
			return nil, fileNothing, callErr
		}
		return responseBody, move.filing(cacheable(responseBody), cacheGeneration), nil
	})
	if err != nil {
		return nil, err
	}
	return decodeHeld[T](op, value)
}

// unpinnedTTL is the lifetime the contract fixes for an operation's entries on
// an unpinned binding. It is deliberately not configurable, so every client
// spends the same round trips on the same calls.
func unpinnedTTL(op string) time.Duration {
	switch op {
	case "scheme.scan":
		return 2 * time.Minute
	case "scheme.describeConcept", "access.rules", "crosswalk.describe":
		return time.Hour
	}
	return 5 * time.Minute
}

// heldSchemeRead reads one of a scheme view's resources once and holds the
// answer as connection state: a repeat, a read after [EzClassifyContext.ClearCache]
// and a read any time later cost no request, until an answer names a different
// resolved composition. The read goes to the concrete version
// [EzClassifyContext.resourceVersion] names, never to "latest".
func heldSchemeRead[T any](s *ContextScheme, ctx context.Context, op string, call func(wireCtx context.Context, version string) (*http.Response, *T, int, []byte, error)) (*T, error) {
	cx := s.cx
	value, err := cx.held.load(ctx, op+s.cacheScope(), 0, true, func(shared context.Context) (any, filing, error) {
		version, err := cx.resourceVersion(shared)
		if err != nil {
			return nil, fileNothing, err
		}
		var body []byte
		_, move, err := doObserving(cx, shared, op, func(wireCtx context.Context) (callResult[T], error) {
			resp, val, status, raw, err := call(wireCtx, version)
			if err != nil {
				return callResult[T]{}, err
			}
			body = raw
			return callResult[T]{val, resp, status, raw}, nil
		})
		return body, move.filing(err == nil, heldGeneration), err
	})
	if err != nil {
		return nil, err
	}
	return decodeHeld[T](op, value)
}

// rejectInvalidText guards an operation whose request carries caller text that
// the server maps back onto by position. JSON encoding replaces each invalid
// UTF-8 byte with a three-byte replacement character, which would shift every
// returned offset relative to the bytes the caller holds, so the SDK refuses
// the call instead of returning positions that do not line up.
func rejectInvalidText(op, text string) error {
	if !utf8.ValidString(text) {
		reason, field := "invalid-unicode", "/text"
		return &InvalidInputError{Op: op, Detail: &ErrorDetail{Reason: &reason, Field: &field}}
	}
	return nil
}

// ContextSchemes is the collection of schemes an [EzClassifyContext] holds. Reach
// it through [EzClassifyContext.Schemes].
type ContextSchemes struct {
	cx *EzClassifyContext

	mu    sync.Mutex
	views map[string]*ContextScheme
}

// Get returns the view of the scheme this Context holds under key, the value
// [ContextDescription] lists as each scheme's Selector. Every call through the
// view, operation and read alike, sends the key as the request's scheme query
// parameter, so the server answers it in that scheme.
// [EzClassifyContext.Scheme] stays the view of the primary scheme and sends
// none.
//
// The server is the authority on which keys exist and resolves the key on each
// call. A key the Context does not hold is answered 404 and returned as an
// [APIError] with code NOT_FOUND and resource kind scheme, not a [ContextNotFoundError]; the call
// never falls back to the primary scheme.
//
// The same key always returns the same view. A view shares the handle's
// binding, resolved version and response cache, and its cached results are
// filed under its key, so one scheme's answer is never served for another. A
// view is safe for concurrent use.
//
// A blank key is a programmer error, so Get panics rather than deferring the
// failure into the first operation.
func (s *ContextSchemes) Get(key string) *ContextScheme {
	if strings.TrimSpace(key) == "" {
		panic("ezclassify: scheme key must not be blank")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if view, ok := s.views[key]; ok {
		return view
	}
	if s.views == nil {
		s.views = make(map[string]*ContextScheme)
	}
	view := &ContextScheme{cx: s.cx, key: &key}
	s.views[key] = view
	return view
}

// ContextScheme groups marking-scheme operations bound to one scheme of an
// [EzClassifyContext]: the primary scheme for [EzClassifyContext.Scheme], or
// the scheme a key names for [ContextSchemes.Get].
type ContextScheme struct {
	cx *EzClassifyContext
	// key names the scheme this view addresses; nil is the primary, and sends
	// no scheme query parameter.
	key *string
}

// cacheScope is the part of a cache key that names the scheme this view
// addresses. The scheme key is quoted so no key can run into the request body
// that follows it in the cache key.
func (s *ContextScheme) cacheScope() string {
	if s.key == nil {
		return ""
	}
	return "|scheme:" + strconv.Quote(*s.key)
}

// Summary returns high-level metadata for this view's scheme: id,
// version, name, description, presentation configuration, default render
// format, and scope label.
func (s *ContextScheme) Summary(ctx context.Context) (*SchemeSummary, error) {
	return heldSchemeRead(s, ctx, "scheme.summary", func(wireCtx context.Context, version string) (*http.Response, *SchemeSummary, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeSummaryWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeSummaryParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// Categories returns the categories declared by this view's scheme.
func (s *ContextScheme) Categories(ctx context.Context) (*[]CategoryView, error) {
	return heldSchemeRead(s, ctx, "scheme.categories", func(wireCtx context.Context, version string) (*http.Response, *[]CategoryView, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeCategoriesWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeCategoriesParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// Concepts returns the concepts declared by this view's scheme.
func (s *ContextScheme) Concepts(ctx context.Context) (*[]ConceptView, error) {
	return heldSchemeRead(s, ctx, "scheme.concepts", func(wireCtx context.Context, version string) (*http.Response, *[]ConceptView, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeConceptsWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeConceptsParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// Formats returns the render formats this view's scheme supports.
func (s *ContextScheme) Formats(ctx context.Context) (*[]FormatView, error) {
	return heldSchemeRead(s, ctx, "scheme.formats", func(wireCtx context.Context, version string) (*http.Response, *[]FormatView, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeFormatsWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeFormatsParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// LabelPresets lists the label presets declared by this view's scheme, the
// scheme [ContextScheme.ApplyPreset] expands them in. The list is empty
// when the scheme declares none. The preset marking strings stay server-side,
// so ApplyPreset is the way to order one.
func (s *ContextScheme) LabelPresets(ctx context.Context) (*[]LabelPresetView, error) {
	return heldSchemeRead(s, ctx, "scheme.labelPresets", func(wireCtx context.Context, version string) (*http.Response, *[]LabelPresetView, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeLabelPresetsWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeLabelPresetsParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// Scopes returns the scopes declared by this view's scheme.
func (s *ContextScheme) Scopes(ctx context.Context) (*[]SchemeScope, error) {
	return heldSchemeRead(s, ctx, "scheme.scopes", func(wireCtx context.Context, version string) (*http.Response, *[]SchemeScope, int, []byte, error) {
		r, err := s.cx.client.wire.CtxSchemeScopesWithResponse(wireCtx, s.cx.id, version, &api.CtxSchemeScopesParams{Scheme: s.key})
		if err != nil {
			return nil, nil, 0, nil, err
		}
		return r.HTTPResponse, r.JSON200, r.StatusCode(), r.Body, nil
	})
}

// ApplyPreset expands the named label preset in this view's scheme and returns
// what [ContextScheme.Validate] answers for the marking it produces, in the format
// the request's OutputFormat names or the scheme's default. A preset id the
// scheme does not declare answers 404.
func (s *ContextScheme) ApplyPreset(ctx context.Context, req ContextSchemeApplyPresetRequest) (*ContextSchemeValidateResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.applyPreset", req, func(wireCtx context.Context) (callResult[ContextSchemeValidateResult], error) {
		r, err := s.cx.client.wire.CtxSchemeApplyPresetWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeApplyPresetParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeValidateResult]{}, err
		}
		return callResult[ContextSchemeValidateResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Process settles what the author typed in Marking together
// with the facts already chosen in Assertions, and answers everything
// [ContextScheme.Validate] answers plus what an author needs to correct and finish
// the marking: the corrections to the text, the proven fix paths, a render for
// each output named in Outputs, and picker options for each category named in
// SuggestFor. Renders is empty unless Outputs names something, and
// SuggestionsFor is nil unless SuggestFor does. Each proposed fix names the
// error IDs it clears in Resolves. The marking may still have other errors.
func (s *ContextScheme) Process(ctx context.Context, req ContextSchemeProcessRequest) (*ContextSchemeProcessResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.process", req, func(wireCtx context.Context) (callResult[ContextSchemeProcessResult], error) {
		r, err := s.cx.client.wire.CtxSchemeProcessWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeProcessParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeProcessResult]{}, err
		}
		return callResult[ContextSchemeProcessResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Validate is the reader's call: it answers the facts a marking states once
// settled, whether they stand (Valid), whether it was right as written
// (InputWasValid), and the one rendering. Send the marking as text in Marking or
// as stated facts in Assertions, exactly one of the two. Neither or both, or
// InputFormat alongside facts, is refused before transport with an
// [InvalidInputError]. Role identifies the marking as a whole or part.
// Scope limits the judgment to one scheme scope. Omit Scope to judge the
// complete marking. Document supplies the rest of the document.
func (s *ContextScheme) Validate(ctx context.Context, req ContextSchemeValidateRequest) (*ContextSchemeValidateResult, error) {
	if err := exclusiveInputError("scheme.validate", req.Marking != nil, req.Assertions != nil, req.InputFormat); err != nil {
		return nil, err
	}
	return cachedSchemeDo(s, ctx, "scheme.validate", req, func(wireCtx context.Context) (callResult[ContextSchemeValidateResult], error) {
		r, err := s.cx.client.wire.CtxSchemeValidateWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeValidateParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeValidateResult]{}, err
		}
		return callResult[ContextSchemeValidateResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Explain returns the step-by-step trace of how the engine settles a marking:
// what it read, the repairs and inferences it applied, and the errors left. It
// takes what [ContextScheme.Process] takes apart from the outputs and categories
// that only add to a process result. Explain and Process keep separate cache
// entries even for the same request.
func (s *ContextScheme) Explain(ctx context.Context, req ContextSchemeExplainRequest) (*ContextSchemeExplainResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.explain", req, func(wireCtx context.Context) (callResult[ContextSchemeExplainResult], error) {
		r, err := s.cx.client.wire.CtxSchemeExplainWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeExplainParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeExplainResult]{}, err
		}
		return callResult[ContextSchemeExplainResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Suggest returns concept and preset choices for text or stated facts,
// exactly one of Marking and Assertions. An empty pointed-to string or slice is
// present input; nil is absent. InputFormat cannot accompany facts. A request
// that breaks either rule is refused before transport with an
// [InvalidInputError]. It says nothing about the marking itself; ask
// [ContextScheme.Validate] or [ContextScheme.Process] for that, or name the categories
// in a process request's SuggestFor to get both in one call.
func (s *ContextScheme) Suggest(ctx context.Context, req ContextSchemeSuggestRequest) (*ContextSchemeSuggestResult, error) {
	if err := exclusiveInputError("scheme.suggest", req.Marking != nil, req.Assertions != nil, req.InputFormat); err != nil {
		return nil, err
	}
	return cachedSchemeDo(s, ctx, "scheme.suggest", req, func(wireCtx context.Context) (callResult[ContextSchemeSuggestResult], error) {
		r, err := s.cx.client.wire.CtxSchemeSuggestWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeSuggestParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeSuggestResult]{}, err
		}
		return callResult[ContextSchemeSuggestResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// SuggestForCategories returns picker options for each requested category,
// keyed by category id. Each category is answered as if its own assertions
// were not yet chosen, so a picker can offer the alternatives to the current
// selection. A request naming no category is answered by an empty map. An
// answer that leaves out a requested category is returned to the caller but
// not cached, so the next call asks the server again.
func (s *ContextScheme) SuggestForCategories(ctx context.Context, req ContextSchemeSuggestForCategoriesRequest) (*ContextSchemeSuggestForCategoriesResult, error) {
	return cachedDoAccepting(s.cx, ctx, "scheme.suggestForCategories", s.cacheScope(), req, answersEveryCategory(req.CategoryIDs), func(wireCtx context.Context) (callResult[ContextSchemeSuggestForCategoriesResult], error) {
		r, err := s.cx.client.wire.CtxSchemeSuggestForCategoriesWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeSuggestForCategoriesParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeSuggestForCategoriesResult]{}, err
		}
		return callResult[ContextSchemeSuggestForCategoriesResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Aggregate combines multiple markings into a single rolled-up marking. Send
// the markings as text in Markings or as assertion sets in AssertionSets,
// exactly one of the two; InputFormat applies to text only. A request that
// breaks either rule is refused before transport with an [InvalidInputError].
// Like a process result, the aggregate result carries the collected notices
// for the marking it produced.
func (s *ContextScheme) Aggregate(ctx context.Context, req ContextSchemeAggregateRequest) (*ContextSchemeAggregateResult, error) {
	if err := exclusiveInputError("scheme.aggregate", req.Markings != nil, req.AssertionSets != nil, req.InputFormat); err != nil {
		return nil, err
	}
	return cachedSchemeDo(s, ctx, "scheme.aggregate", req, func(wireCtx context.Context) (callResult[ContextSchemeAggregateResult], error) {
		r, err := s.cx.client.wire.CtxSchemeAggregateWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeAggregateParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeAggregateResult]{}, err
		}
		return callResult[ContextSchemeAggregateResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Scan finds markings embedded in free text. Each match carries what
// [ContextScheme.Validate] answers for that marking, read in the role it was found
// in. Set req.Document to the markings the document carries outside Text, such
// as a whole held in another field; the result's Unmarked spans then reflect
// the whole document's requirement. Scan returns an [InvalidInputError] for
// invalid UTF-8. [UTF8Slice] extracts a span from the text as supplied.
// A nil Errors pointer on an unread mark means it was never evaluated.
func (s *ContextScheme) Scan(ctx context.Context, req ContextSchemeScanRequest) (*ContextSchemeScanResult, error) {
	if err := rejectInvalidText("scheme.scan", req.Text); err != nil {
		return nil, err
	}
	return cachedSchemeDo(s, ctx, "scheme.scan", req, func(wireCtx context.Context) (callResult[ContextSchemeScanResult], error) {
		r, err := s.cx.client.wire.CtxSchemeScanWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeScanParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeScanResult]{}, err
		}
		return callResult[ContextSchemeScanResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Render turns assertions into a marking string.
func (s *ContextScheme) Render(ctx context.Context, req ContextSchemeRenderRequest) (*ContextSchemeRenderResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.render", req, func(wireCtx context.Context) (callResult[ContextSchemeRenderResult], error) {
		r, err := s.cx.client.wire.CtxSchemeRenderWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeRenderParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeRenderResult]{}, err
		}
		return callResult[ContextSchemeRenderResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// CheckCoverage reports whether the whole marking covers every part.
func (s *ContextScheme) CheckCoverage(ctx context.Context, req ContextSchemeCheckCoverageRequest) (*ContextSchemeCoverageResult, error) {
	return do(s.cx, ctx, "scheme.checkCoverage", func(wireCtx context.Context) (callResult[ContextSchemeCoverageResult], error) {
		r, err := s.cx.client.wire.CtxSchemeCheckCoverageWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeCheckCoverageParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeCoverageResult]{}, err
		}
		return callResult[ContextSchemeCoverageResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// DescribeConcept returns a concept's definition, guidance, and applicable
// rules. view optionally selects the concept property used for the display
// name; pass nil for the default.
func (s *ContextScheme) DescribeConcept(ctx context.Context, conceptID, categoryID string, view *string) (*ContextSchemeConceptDescriptionResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.describeConcept", map[string]any{"conceptId": conceptID, "categoryId": categoryID, "view": view}, func(wireCtx context.Context) (callResult[ContextSchemeConceptDescriptionResult], error) {
		params := &api.CtxSchemeDescribeConceptParams{
			ConceptID:  conceptID,
			CategoryID: categoryID,
			View:       view,
			Scheme:     s.key,
		}
		r, err := s.cx.client.wire.CtxSchemeDescribeConceptWithResponse(wireCtx, s.cx.id, s.cx.segment, params, s.cx.editors...)
		if err != nil {
			return callResult[ContextSchemeConceptDescriptionResult]{}, err
		}
		return callResult[ContextSchemeConceptDescriptionResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Diff compares two marking strings.
func (s *ContextScheme) Diff(ctx context.Context, req ContextSchemeDiffRequest) (*ContextSchemeDiffResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.diff", req, func(wireCtx context.Context) (callResult[ContextSchemeDiffResult], error) {
		r, err := s.cx.client.wire.CtxSchemeDiffWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeDiffParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeDiffResult]{}, err
		}
		return callResult[ContextSchemeDiffResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Notices collects the concept notices for a set of assertions. Use it when the
// assertions came from somewhere other than a call on this SDK. Every result
// that describes a marking already carries the same list on its Notices field,
// so reading the notices for a marking this context processed takes no second
// call.
func (s *ContextScheme) Notices(ctx context.Context, req ContextSchemeNoticesRequest) (*ContextSchemeNoticesResult, error) {
	return do(s.cx, ctx, "scheme.notices", func(wireCtx context.Context) (callResult[ContextSchemeNoticesResult], error) {
		r, err := s.cx.client.wire.CtxSchemeNoticesWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeNoticesParams{Scheme: s.key}, req, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeNoticesResult]{}, err
		}
		return callResult[ContextSchemeNoticesResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// View returns a render-ready structural view of this view's scheme. The
// answer goes through the response cache.
func (s *ContextScheme) View(ctx context.Context) (*ContextSchemeViewResult, error) {
	return cachedSchemeDo(s, ctx, "scheme.view", nil, func(wireCtx context.Context) (callResult[ContextSchemeViewResult], error) {
		r, err := s.cx.client.wire.CtxSchemeViewWithResponse(wireCtx, s.cx.id, s.cx.segment, &api.CtxSchemeViewParams{Scheme: s.key}, s.cx.editors...)

		if err != nil {
			return callResult[ContextSchemeViewResult]{}, err
		}
		return callResult[ContextSchemeViewResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// ContextGuide groups guide operations bound to an [EzClassifyContext].
type ContextGuide struct{ cx *EzClassifyContext }

// Scan finds guide rule matches in free text, in one guide when GuideID names
// it. A GuideID the Context does not hold, a blank one included, is answered
// with a [GuideNotFoundError]. Text must be valid UTF-8; Scan returns an
// [InvalidInputError] otherwise, because encoding an invalid byte would shift
// the returned positions away from the caller's own text.
func (g *ContextGuide) Scan(ctx context.Context, req ContextGuideScanRequest) (*ContextGuideScanResult, error) {
	if err := rejectInvalidText("guide.scan", req.Text); err != nil {
		return nil, err
	}
	return do(g.cx, ctx, "guide.scan", func(wireCtx context.Context) (callResult[ContextGuideScanResult], error) {
		r, err := g.cx.client.wire.CtxGuideScanWithResponse(wireCtx, g.cx.id, g.cx.segment, nil, req, g.cx.editors...)
		if err != nil {
			return callResult[ContextGuideScanResult]{}, err
		}
		return callResult[ContextGuideScanResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Evaluate combines selections grouped by guide. An empty group names its
// guide without selecting any rules. An unknown guide returns [GuideNotFoundError].
func (g *ContextGuide) Evaluate(ctx context.Context, req ContextGuideEvaluateRequest) (*ContextGuideEvaluationResult, error) {
	return do(g.cx, ctx, "guide.evaluate", func(wireCtx context.Context) (callResult[ContextGuideEvaluationResult], error) {
		r, err := g.cx.client.wire.CtxGuideEvaluateWithResponse(wireCtx, g.cx.id, g.cx.segment, nil, req, g.cx.editors...)
		if err != nil {
			return callResult[ContextGuideEvaluationResult]{}, err
		}
		return callResult[ContextGuideEvaluationResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// View returns a render-ready structural view of a guide. guideID names the
// guide when the Context holds more than one; pass nil to use the first guide.
// The id is sent as given. One the Context does not hold, a blank one
// included, is answered with a [GuideNotFoundError]. The answer goes through the response cache like [ContextScheme.View].
func (g *ContextGuide) View(ctx context.Context, guideID *string) (*ContextGuideViewResult, error) {
	return cachedDo(g.cx, ctx, "guide.view", guideViewQuery(guideID), func(wireCtx context.Context) (callResult[ContextGuideViewResult], error) {
		r, err := g.cx.client.wire.CtxGuideViewWithResponse(wireCtx, g.cx.id, g.cx.segment, &api.CtxGuideViewParams{GuideID: guideID}, g.cx.editors...)
		if err != nil {
			return callResult[ContextGuideViewResult]{}, err
		}
		return callResult[ContextGuideViewResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// guideViewQuery is the request identity of a guide view: its one query
// parameter, left out when unset as it is left out of the request.
func guideViewQuery(guideID *string) map[string]string {
	if guideID == nil {
		return map[string]string{}
	}
	return map[string]string{"guideId": *guideID}
}

// ContextAccess groups access-control operations bound to an [EzClassifyContext].
type ContextAccess struct{ cx *EzClassifyContext }

// Check evaluates whether a subject may access tagged data. The request carries
// payload only, with no schemeID; the context selects the access policy.
func (a *ContextAccess) Check(ctx context.Context, req ContextAccessCheckRequest) (*ContextAccessDecisionResult, error) {
	call := func(wireCtx context.Context) (callResult[ContextAccessDecisionResult], error) {
		r, err := a.cx.client.wire.CtxAccessCheckWithResponse(wireCtx, a.cx.id, a.cx.segment, nil, req, a.cx.editors...)
		if err != nil {
			return callResult[ContextAccessDecisionResult]{}, err
		}
		return callResult[ContextAccessDecisionResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	}
	return do(a.cx, ctx, "access.check", call)
}

// DescribeRequirements summarizes the access requirements for a marking.
func (a *ContextAccess) DescribeRequirements(ctx context.Context, req ContextAccessDescribeRequirementsRequest) (*ContextAccessRequirementsResult, error) {
	return do(a.cx, ctx, "access.describeRequirements", func(wireCtx context.Context) (callResult[ContextAccessRequirementsResult], error) {
		r, err := a.cx.client.wire.CtxAccessDescribeRequirementsWithResponse(wireCtx, a.cx.id, a.cx.segment, nil, req, a.cx.editors...)
		if err != nil {
			return callResult[ContextAccessRequirementsResult]{}, err
		}
		return callResult[ContextAccessRequirementsResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Rules lists each access requirement, when it applies and the subject
// attributes it needs.
func (a *ContextAccess) Rules(ctx context.Context) (*AccessRules, error) {
	return cachedDo(a.cx, ctx, "access.rules", nil, func(wireCtx context.Context) (callResult[AccessRules], error) {
		r, err := a.cx.client.wire.CtxAccessRulesWithResponse(wireCtx, a.cx.id, a.cx.segment, nil, a.cx.editors...)
		if err != nil {
			return callResult[AccessRules]{}, err
		}
		return callResult[AccessRules]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// ContextCrosswalk groups crosswalk operations bound to an [EzClassifyContext].
type ContextCrosswalk struct{ cx *EzClassifyContext }

// Describe lists every crosswalk the Context holds, in declaration order: its
// source and target as the scheme selectors the Context description lists,
// and the mappings and selections a translation applies. The list is empty
// when the Context declares none. The answer goes through the response cache
// like [ContextAccess.Rules].
func (c *ContextCrosswalk) Describe(ctx context.Context) (*CrosswalkDescription, error) {
	return cachedDo(c.cx, ctx, "crosswalk.describe", nil, func(wireCtx context.Context) (callResult[CrosswalkDescription], error) {
		r, err := c.cx.client.wire.CtxCrosswalkDescribeWithResponse(wireCtx, c.cx.id, c.cx.segment, nil, c.cx.editors...)
		if err != nil {
			return callResult[CrosswalkDescription]{}, err
		}
		return callResult[CrosswalkDescription]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Translate applies the named directional crosswalk to a source marking and
// reports the treatment of every source assertion: what carried, what needs
// review, and what no mapping covers. Send exactly one of the request's
// rendered marking or its structured assertions; neither or both is refused
// before transport with an [InvalidInputError].
//
// Result.ValueByDiscriminator returns either a completed translation or a
// prohibition. A completed translation reports a losing candidate as
// "not-selected" and a deliberate omission as "omit".
func (c *ContextCrosswalk) Translate(ctx context.Context, req ContextCrosswalkTranslateRequest) (*ContextCrosswalkTranslationResult, error) {
	if err := exclusiveInputError("crosswalk.translate", req.Marking != nil, req.Assertions != nil, nil); err != nil {
		return nil, err
	}
	return do(c.cx, ctx, "crosswalk.translate", func(wireCtx context.Context) (callResult[ContextCrosswalkTranslationResult], error) {
		r, err := c.cx.client.wire.CtxCrosswalkTranslateWithResponse(wireCtx, c.cx.id, c.cx.segment, nil, req, c.cx.editors...)
		if err != nil {
			return callResult[ContextCrosswalkTranslationResult]{}, err
		}
		return callResult[ContextCrosswalkTranslationResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// ContextDocument groups document-level operations bound to an [EzClassifyContext].
type ContextDocument struct{ cx *EzClassifyContext }

// Audit runs a full document audit: whole-marking adequacy, per-part coverage,
// and unmarked-content detection.
func (d *ContextDocument) Audit(ctx context.Context, req ContextDocumentAuditRequest) (*ContextDocumentAuditResult, error) {
	if err := rejectInvalidText("document.audit", req.Text); err != nil {
		return nil, err
	}
	return do(d.cx, ctx, "document.audit", func(wireCtx context.Context) (callResult[ContextDocumentAuditResult], error) {
		r, err := d.cx.client.wire.CtxDocumentAuditWithResponse(wireCtx, d.cx.id, d.cx.segment, nil, req, d.cx.editors...)
		if err != nil {
			return callResult[ContextDocumentAuditResult]{}, err
		}
		return callResult[ContextDocumentAuditResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}

// Decide records one person's decision on a guide finding and answers with the
// audit that decision leads to. The request's Determination names the finding and
// whether it applies, and its Actor names the person as your application
// identified them. The runtime judges the Actor, the DocumentDate and the
// determination's Reason, and refuses them as an [InvalidInputError] with detail
// "invalid-actor", "invalid-document-date" or "invalid-reason".
//
// The result's Recorded is true only when the runtime's audit log kept the
// record. The call is never cached, and the SDK sends a decision once and never
// resends it. An HTTP client or transport you supply through [WithHTTPClient]
// must not retry it either. After a timeout or any failure once the request
// has left, it is unknown whether the runtime recorded the decision; ask again
// only when you want a second record. A decision on a finding the document does
// not hold is refused as an [InvalidInputError] with detail "unknown-finding".
// The call ends with ctx and the client's request timeout.
func (d *ContextDocument) Decide(ctx context.Context, req ContextDocumentDecisionRequest) (*ContextDocumentDecisionResult, error) {
	if err := rejectInvalidText("document.decide", req.Text); err != nil {
		return nil, err
	}
	return do(d.cx, ctx, "document.decide", func(wireCtx context.Context) (callResult[ContextDocumentDecisionResult], error) {
		r, err := d.cx.client.wire.CtxDocumentDecisionWithResponse(wireCtx, d.cx.id, d.cx.segment, nil, req, d.cx.editors...)
		if err != nil {
			return callResult[ContextDocumentDecisionResult]{}, err
		}
		return callResult[ContextDocumentDecisionResult]{r.JSON200, r.HTTPResponse, r.StatusCode(), r.Body}, nil
	})
}
