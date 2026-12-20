package ezclassify

import "net/http"

// The error codes the runtime classifies a refusal by. Callers branch on the
// code, never on the message.
const (
	invalidInputCode = "INVALID_INPUT"
	bodyLimitCode    = "BODY_LIMIT"
	workLimitCode    = "WORK_LIMIT"
)

// WorkLimitError is returned when the server refuses a call with 413 and code
// WORK_LIMIT: the call reached the deployment's work ceiling before it could
// produce a complete answer, so the server returned nothing rather than a
// partial or invalid result. The same request gets the same answer; send less,
// such as fewer entries or a shorter document. It wraps the underlying
// [APIError].
type WorkLimitError struct {
	// Limit names the limit the call reached: "input-length", "transitions",
	// "lookups", "live-states" or "sweep". It is empty when the server did not
	// name one.
	Limit string
	// APIError carries the underlying 413 response.
	APIError *APIError
}

// Error reports the refusal as the underlying [APIError] does, with the
// operation, the status and the server's body, which names the limit.
func (e *WorkLimitError) Error() string { return apiErrorText(e.APIError) }

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *WorkLimitError) Unwrap() error { return unwrapAPIError(e.APIError) }

// BodyLimitError is returned when the server refuses a call with 413 and code
// BODY_LIMIT: the request body is larger than the deployment accepts. It wraps
// the underlying [APIError].
type BodyLimitError struct {
	// APIError carries the underlying 413 response.
	APIError *APIError
}

// Error reports the failure as the underlying [APIError] does: the
// operation, the status and the server's body.
func (e *BodyLimitError) Error() string { return apiErrorText(e.APIError) }

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *BodyLimitError) Unwrap() error { return unwrapAPIError(e.APIError) }

// UnavailableError is returned when the server answers 503: it is already
// handling as many requests as the deployment allows and turned this one away,
// or a source the Context resolves from is temporarily unavailable. The same
// request may succeed later. The wrapped [APIError]'s RetryAfter is how long
// the server asked the caller to wait, zero when it named no wait. The client
// never waits or retries on its own.
type UnavailableError struct {
	// APIError carries the underlying 503 response.
	APIError *APIError
}

// Error reports the failure as the underlying [APIError] does: the
// operation, the status and the server's body.
func (e *UnavailableError) Error() string { return apiErrorText(e.APIError) }

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *UnavailableError) Unwrap() error { return unwrapAPIError(e.APIError) }

// ServerTimeoutError is returned when the server answers 504: the request ran
// past the deployment's time limit for one request and the server stopped
// waiting for its answer. It is the server's limit, not the caller's own
// deadline, which is reported as [context.DeadlineExceeded]. The same request
// may succeed when the server is less busy. It wraps the underlying [APIError].
type ServerTimeoutError struct {
	// APIError carries the underlying 504 response.
	APIError *APIError
}

// Error reports the failure as the underlying [APIError] does: the
// operation, the status and the server's body.
func (e *ServerTimeoutError) Error() string { return apiErrorText(e.APIError) }

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *ServerTimeoutError) Unwrap() error { return unwrapAPIError(e.APIError) }

// GuideNotFoundError is returned when the server answers 404 with code
// NOT_FOUND and resource kind guide. The Context exists but holds no guide with the guide id the
// request named, a blank id included. The id goes to the server as given, and
// no other guide answers in its place. The answer leaves the handle's cache in
// place. It wraps the underlying [APIError].
type GuideNotFoundError struct {
	// APIError carries the underlying 404 response.
	APIError *APIError
}

// Error reports the failure as the underlying [APIError] does: the
// operation, the status and the server's body, which names the guide id.
func (e *GuideNotFoundError) Error() string { return apiErrorText(e.APIError) }

// Unwrap returns the underlying [APIError] so [errors.As] can reach it.
func (e *GuideNotFoundError) Unwrap() error { return unwrapAPIError(e.APIError) }

// unwrapAPIError returns an untyped nil when unset: a typed-nil *APIError
// inside the error interface would satisfy errors.As and then panic in Error().
func unwrapAPIError(apiErr *APIError) error {
	if apiErr == nil {
		return nil
	}
	return apiErr
}

func apiErrorText(apiErr *APIError) string {
	if apiErr == nil {
		return "ezclassify: rest-api error"
	}
	return apiErr.Error()
}

// classifyAPIError returns the typed error a non-2xx answer maps to, or the
// [APIError] itself when its status and code name none.
func classifyAPIError(apiErr *APIError) error {
	if apiErr.Response == nil {
		return apiErr
	}
	code, detail := apiErr.Response.Code, apiErr.Response.Detail
	switch {
	case apiErr.StatusCode == http.StatusRequestEntityTooLarge && code == workLimitCode:
		var limit string
		if detail != nil && detail.Limit != nil {
			limit = *detail.Limit
		}
		return &WorkLimitError{Limit: limit, APIError: apiErr}
	case apiErr.StatusCode == http.StatusRequestEntityTooLarge && code == bodyLimitCode:
		return &BodyLimitError{APIError: apiErr}
	case apiErr.StatusCode == http.StatusBadRequest && code == invalidInputCode:
		return &InvalidInputError{Op: apiErr.Op, Detail: detail, APIError: apiErr}
	case apiErr.StatusCode == http.StatusNotFound && missingResource(apiErr, "guide"):
		return &GuideNotFoundError{APIError: apiErr}
	case apiErr.StatusCode == http.StatusServiceUnavailable && code == "UNAVAILABLE":
		return &UnavailableError{APIError: apiErr}
	case apiErr.StatusCode == http.StatusGatewayTimeout && code == "TIMEOUT":
		return &ServerTimeoutError{APIError: apiErr}
	}
	return apiErr
}

func missingResource(err *APIError, kind string) bool {
	resp := err.Response
	return resp != nil && resp.Code == "NOT_FOUND" && resp.Detail != nil && resp.Detail.Resource != nil && resp.Detail.Resource.Kind == kind
}
