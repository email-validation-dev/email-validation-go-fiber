// The check itself, with no web framework in it: the same file in our Gin, Echo and Fiber packages apart from its
// package clause. The framework's own file reads the address from a request and answers it; this file decides.
//
// One POST /v1/validate per address, never retried, through the official Go SDK (which keeps the key out of every
// error and never follows a redirect). A check that cannot be made (our API slow, down, out of credits, rate limited,
// a wrong key) lets the address through unless FailClosed is set, with one warning line holding our error code and
// request id, never the address or the key. What our API answers is passed on only in our own shape (our error codes,
// request ids and reasons) and never with 12 characters of the key in a row (a broken or hostile proxy in front of our
// API that quotes the Authorization header back).

package evfiber

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"email-validation.org/go/emailvalidation"
)

// USBaseURL and EUBaseURL are the only two places the API key is ever sent.
const (
	USBaseURL = emailvalidation.DefaultBaseURL
	EUBaseURL = emailvalidation.EUBaseURL
)

// UserAgent is sent with every check.
const UserAgent = "email-validation-" + platform + "/" + Version + " (email-validation-go/" + emailvalidation.Version + ")"

// DefaultBlock is what Config.Block holds when it is nil: only a definite invalid address is refused.
var DefaultBlock = []emailvalidation.Status{emailvalidation.StatusInvalid}

const (
	// a value longer than this many bytes, or not shaped x@y, is not an address: nothing is sent
	maxAddressLength = 254
	// ServerTimeout's range and default, in seconds (the API's own validate_timeout_s)
	minServerTimeout     = 5
	maxServerTimeout     = 15
	defaultServerTimeout = 5
	// the default wait for our answer: a few seconds above ServerTimeout, so a slow check comes back unknown (free)
	// instead of failing open
	minClientTimeout = 8 * time.Second
	// after a 429 or 503 (not key_daily_cap) no check is sent for Retry-After seconds, or this long without one
	defaultPause = 30 * time.Second
	maxPause     = 300 * time.Second
)

// Config is the settings of a Checker. The zero value works when EV_API_KEY is set.
type Config struct {
	// APIKey is your secret API key (ev_live_…). Empty: the EV_API_KEY environment variable, read once by New. Without
	// either, nothing is checked.
	APIKey string
	// EU sends every check to EUBaseURL (EU data residency: the same key and credits). Default: USBaseURL.
	EU bool
	// Block lists the statuses that refuse an address. nil: DefaultBlock (only invalid). An empty, non-nil slice
	// refuses none. An unknown result our side could not finish (reason timeout or internal_error) never refuses.
	Block []emailvalidation.Status
	// StopOnRemove also refuses every result whose action is remove, whatever its status and whatever Block says: a
	// known spam trap or complainer is valid with the action remove. An unknown result is never refused by it. Default
	// false: only Block decides.
	StopOnRemove bool
	// FailClosed refuses the address (HTTP 503) when the check cannot be made. Default false: it goes through.
	FailClosed bool
	// ServerTimeout is how many seconds our API may spend on the check, 5 to 15. 0: 5.
	ServerTimeout int
	// Timeout is how long to wait for our answer, body included. 0: 8 s, or ServerTimeout + 3 s when that is more.
	Timeout time.Duration
	// HTTPClient's Transport carries the requests (a proxy, your TLS settings). Only its Transport is used, under
	// ours: the key goes only to USBaseURL or EUBaseURL and redirects are never followed. nil: a transport of our own.
	HTTPClient *http.Client
	// Logger gets one warning line per check that could not be made. nil: slog.Default(). To log nothing:
	// slog.New(slog.DiscardHandler).
	Logger *slog.Logger
}

// Skip says why an Outcome has no Result.
type Skip string

// Why an address was not checked.
const (
	// SkipMissing: no address (absent or blank). Nothing is sent and nothing is refused: your own validation decides.
	SkipMissing Skip = "missing"
	// SkipNotAnAddress: a value that cannot be an address (no string, over 254 bytes or not shaped x@y), refused when
	// invalid is in Block, or with StopOnRemove; or more than one address, or one inside an array or object, refused
	// unless Block is empty and StopOnRemove off. Nothing is sent.
	SkipNotAnAddress Skip = "not_an_address"
	// SkipTimeout: no answer within Timeout.
	SkipTimeout Skip = "timeout"
	// SkipCanceled: the request's context ended first (the visitor went away).
	SkipCanceled Skip = "canceled"
	// SkipNetworkError: no connection to our API.
	SkipNetworkError Skip = "network_error"
	// SkipRateLimited: a 429 or 503 answer; checks pause until its Retry-After.
	SkipRateLimited Skip = "rate_limited"
	// SkipPaused: a check during that pause (nothing is sent or logged).
	SkipPaused Skip = "paused"
	// SkipAPIError: any other error answer (Outcome.Err holds our code: unauthorized, insufficient_credits,
	// forbidden, key_daily_cap, …).
	SkipAPIError Skip = "api_error"
	// SkipUnexpectedResponse: a redirect, or an answer that is not a result.
	SkipUnexpectedResponse Skip = "unexpected_response"
	// SkipUnreadable: a request body that may hold the address but could not be read (over 1 MiB, a read error, a
	// broken multipart form). Nothing is sent; it goes on, or is refused (503) with FailClosed, with one warning line.
	SkipUnreadable Skip = "unreadable"
	// SkipMissingKey: New found no API key. Nothing is sent and nothing more is logged; the address goes on, or is refused
	// (503) with FailClosed.
	SkipMissingKey Skip = "missing_key"
)

// Outcome is what one check gives: our API's result, or why there is none, and whether the address is refused.
type Outcome struct {
	// Result is our API's answer, or nil when the address was not checked.
	Result *emailvalidation.ValidationResult
	// Blocked is true when the address is refused.
	Blocked bool
	// Skipped says why there is no Result ("" when there is one).
	Skipped Skip
	// Err is the SDK's error of a check that failed (an *emailvalidation.Error: Code, Status, RequestID; never the
	// key or the address), else nil.
	Err error
	// a valid address refused only for its action: the person's answer says neither (see BlockedError.Code)
	actionOnly bool
}

// Checker checks addresses. Create it once with New and share it: it is safe for concurrent use.
type Checker struct {
	client       *emailvalidation.Client // nil without an API key
	key          string
	own          *http.Transport
	block        []emailvalidation.Status
	stopOnRemove bool
	failClosed   bool
	server       int
	logger       *slog.Logger
	pausedUntil  atomic.Int64
	now          func() time.Time
}

// New checks the settings once, at start-up: a mistake is an error here instead of addresses let through
// unchecked. Its messages name the setting, never its value. A missing API key is no error, so your program starts
// without one: nothing is checked (SkipMissingKey), and New logs one warning line.
func New(cfg Config) (*Checker, error) {
	key := cfg.APIKey
	if key == "" {
		key = os.Getenv("EV_API_KEY")
	}
	key = strings.TrimSpace(key)
	block := DefaultBlock
	if cfg.Block != nil {
		block = []emailvalidation.Status{}
		for _, s := range cfg.Block {
			if !slices.Contains(emailvalidation.Statuses, s) {
				return nil, fmt.Errorf("email-validation: Config.Block: %q is not a status (valid, invalid, catch_all, unknown, disposable)", string(s))
			}
			if !slices.Contains(block, s) {
				block = append(block, s)
			}
		}
	}
	server := cfg.ServerTimeout
	if server == 0 {
		server = defaultServerTimeout
	}
	if server < minServerTimeout || server > maxServerTimeout {
		return nil, errors.New("email-validation: Config.ServerTimeout must be 5 to 15 seconds")
	}
	timeout := cfg.Timeout
	if timeout < 0 {
		return nil, errors.New("email-validation: Config.Timeout must not be negative")
	}
	if timeout == 0 {
		timeout = max(minClientTimeout, time.Duration(server+3)*time.Second)
	}
	origin := USBaseURL
	if cfg.EU {
		origin = EUBaseURL
	}
	ck := &Checker{
		key: key, block: block, stopOnRemove: cfg.StopOnRemove, failClosed: cfg.FailClosed, server: server,
		logger: cfg.Logger, now: time.Now,
	}
	if ck.logger == nil {
		ck.logger = slog.Default()
	}
	if key == "" {
		then := "let through (fail open)"
		if ck.failClosed {
			then = "refused (fail closed)"
		}
		ck.logger.Warn("email-validation: no API key is set, so no address is checked; every address is " + then + ". Set EV_API_KEY.")
		return ck, nil
	}
	var base http.RoundTripper
	if cfg.HTTPClient != nil {
		base = cfg.HTTPClient.Transport
	}
	if base == nil {
		ck.own = &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        16,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		base = ck.own
	}
	client, err := emailvalidation.New(key,
		emailvalidation.WithBaseURL(origin),
		emailvalidation.WithTimeout(timeout),
		emailvalidation.WithMaxRetries(0),
		emailvalidation.WithHTTPClient(&http.Client{Transport: &guard{origin: origin, base: base}}),
	)
	if err != nil {
		// the SDK refuses a key with whitespace inside; its message never holds the key
		return nil, errors.New("email-validation: the API key is not valid (no whitespace)")
	}
	ck.client = client
	return ck, nil
}

// Close releases the idle connections of the transport New made (never those of your Config.HTTPClient).
func (ck *Checker) Close() error {
	if ck.own != nil {
		ck.own.CloseIdleConnections()
	}
	return nil
}

// Check checks one address. Under a context the middleware passed on (the request's), an address already checked
// for that request is not sent again. It never panics on our API's account and never returns nil.
func (ck *Checker) Check(ctx context.Context, email string) *Outcome {
	email = strings.TrimSpace(email)
	if email == "" {
		return &Outcome{Skipped: SkipMissing}
	}
	if ck.client == nil {
		return ck.noKey()
	}
	if !looksLikeAddress(email) {
		return ck.notAnAddress()
	}
	m, _ := ctx.Value(memoKey{}).(*memo)
	if m == nil {
		return ck.send(ctx, email)
	}
	return m.do(ck, email, func() *Outcome { return ck.send(ctx, email) })
}

// unreadable is a request whose body could not be read: as a check that could not be made.
func (ck *Checker) unreadable() *Outcome {
	if ck.client == nil {
		return ck.noKey()
	}
	return ck.unfinished(SkipUnreadable, nil)
}

// noKey is every check of a Checker without an API key: New said so once, so nothing is logged here.
func (ck *Checker) noKey() *Outcome { return &Outcome{Skipped: SkipMissingKey, Blocked: ck.failClosed} }

func (ck *Checker) notAnAddress() *Outcome {
	if ck.client == nil {
		return ck.noKey()
	}
	// our API would answer invalid with the action remove
	return &Outcome{Skipped: SkipNotAnAddress, Blocked: ck.stopOnRemove || slices.Contains(ck.block, emailvalidation.StatusInvalid)}
}

// unsure is a request with an address that was not checked, because nobody knows which one the handler takes: refused
// while anything is.
func (ck *Checker) unsure() *Outcome {
	if ck.client == nil {
		return ck.noKey()
	}
	return &Outcome{Skipped: SkipNotAnAddress, Blocked: ck.stopOnRemove || len(ck.block) > 0}
}

func looksLikeAddress(email string) bool {
	if len(email) > maxAddressLength || strings.ContainsAny(email, " \t\r\n\v\f") {
		return false
	}
	at := strings.IndexByte(email, '@')
	return at > 0 && at < len(email)-1 && strings.Count(email, "@") == 1
}

// send makes the one POST /v1/validate of an address.
func (ck *Checker) send(ctx context.Context, email string) *Outcome {
	if ck.now().UnixNano() < ck.pausedUntil.Load() {
		return &Outcome{Skipped: SkipPaused, Blocked: ck.failClosed}
	}
	r, err := ck.client.Validate(ctx, email, &emailvalidation.ValidateOptions{TimeoutSeconds: ck.server})
	if err != nil {
		return ck.failed(err)
	}
	if !slices.Contains(emailvalidation.Statuses, r.Status) {
		return ck.unfinished(SkipUnexpectedResponse, nil)
	}
	r = keyFree(r, ck.key)
	ourSide := r.Status == emailvalidation.StatusUnknown &&
		(r.Reason == emailvalidation.ReasonTimeout || r.Reason == emailvalidation.ReasonInternalError)
	listed := slices.Contains(ck.block, r.Status)
	// an unknown result, and an answer without an action or with retry_later, is never refused for its action
	remove := ck.stopOnRemove && r.Action == emailvalidation.ActionRemove && r.Status != emailvalidation.StatusUnknown
	return &Outcome{
		Result:     r,
		Blocked:    (listed || remove) && !ourSide,
		actionOnly: remove && !listed && r.Status == emailvalidation.StatusValid,
	}
}

// failed turns an SDK error into a check that could not be made.
func (ck *Checker) failed(err error) *Outcome {
	var e *emailvalidation.Error
	if !errors.As(err, &e) {
		return ck.unfinished(SkipAPIError, err)
	}
	e = errorKeyFree(e, ck.key)
	err = e
	switch {
	case e.Code == emailvalidation.CodeTimeout:
		return ck.unfinished(SkipTimeout, err)
	case e.Code == emailvalidation.CodeAborted:
		return ck.unfinished(SkipCanceled, err)
	case e.Status == 0:
		return ck.unfinished(SkipNetworkError, err)
	case (e.Status == 429 || e.Status == 503) && e.Code != emailvalidation.CodeKeyDailyCap:
		pause := defaultPause
		if e.RetryAfter != nil {
			// compared in seconds first: a huge Retry-After must not overflow time.Duration
			pause = maxPause
			if float64(*e.RetryAfter) < maxPause.Seconds() {
				pause = time.Duration(*e.RetryAfter) * time.Second
			}
		}
		// the later end wins: a short Retry-After answered at the same time never shortens a longer pause
		end := ck.now().Add(pause).UnixNano()
		for {
			cur := ck.pausedUntil.Load()
			if end <= cur || ck.pausedUntil.CompareAndSwap(cur, end) {
				break
			}
		}
		return ck.unfinished(SkipRateLimited, err)
	case e.Status < 400 || e.Code == emailvalidation.CodeUnexpectedResponse:
		return ck.unfinished(SkipUnexpectedResponse, err)
	}
	return ck.unfinished(SkipAPIError, err)
}

// unfinished logs one warning line (our code, the HTTP status and our request id; never the address or the key).
func (ck *Checker) unfinished(why Skip, err error) *Outcome {
	code, status, requestID := "none", 0, "none"
	var e *emailvalidation.Error
	if errors.As(err, &e) {
		code, status = string(e.Code), e.Status
		if e.RequestID != "" {
			requestID = e.RequestID
		}
	}
	then := "let through (fail open)"
	if ck.failClosed {
		then = "refused (fail closed)"
	}
	ck.logger.Warn("email-validation: the address was not checked; it was "+then,
		"why", string(why), "code", code, "http", status, "request_id", requestID)
	return &Outcome{Skipped: why, Blocked: ck.failClosed, Err: err}
}

// sharesKey is true when text holds 12 or more characters of the key in a row: such a value is never kept.
func sharesKey(text, key string) bool {
	const run = 12
	if len(key) < run {
		return key != "" && strings.Contains(text, key)
	}
	for i := 0; i+run <= len(key); i++ {
		if strings.Contains(text, key[i:i+run]) {
			return true
		}
	}
	return false
}

var (
	codeShape      = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	requestIDShape = regexp.MustCompile(`^req_[A-Za-z0-9]{1,60}$`)
	reasonShape    = regexp.MustCompile(`^[a-z_]{1,64}$`)
)

// requestIDOf is a request id of our shape (req_ and letters or digits), else "".
func requestIDOf(value, key string) string {
	if requestIDShape.MatchString(value) && !sharesKey(value, key) {
		return value
	}
	return ""
}

// errorKeyFree is a copy of an SDK error with our code, our request id, a message that does not quote the key, and
// no cause when the cause (or anything it wraps) quotes it, whichever SDK version made the error.
func errorKeyFree(e *emailvalidation.Error, key string) *emailvalidation.Error {
	c := *e
	if !codeShape.MatchString(string(c.Code)) || sharesKey(string(c.Code), key) {
		c.Code = emailvalidation.CodeUnexpectedResponse
	}
	if sharesKey(c.Message, key) {
		c.Message = string(c.Code)
	}
	c.RequestID = requestIDOf(c.RequestID, key)
	if causeSharesKey(c.Err, key, 0) {
		c.Err = nil
	}
	return &c
}

// causeSharesKey is true when err, or any error it wraps, holds 12 characters of the key in a row.
func causeSharesKey(err error, key string, depth int) bool {
	if err == nil {
		return false
	}
	if depth > 32 || sharesKey(err.Error(), key) || sharesKey(fmt.Sprintf("%+v", err), key) {
		return true
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		for _, inner := range u.Unwrap() {
			if causeSharesKey(inner, key, depth+1) {
				return true
			}
		}
	case interface{ Unwrap() error }:
		return causeSharesKey(u.Unwrap(), key, depth+1)
	}
	return false
}

// keyFree is a copy of our API's result without anything that quotes the key: such a field is emptied, the reason
// kept only in our shape and the request id only as ours.
func keyFree(r *emailvalidation.ValidationResult, key string) *emailvalidation.ValidationResult {
	c := *r
	text := func(s string) string {
		if sharesKey(s, key) {
			return ""
		}
		return s
	}
	optional := func(p *string) *string {
		if p == nil || sharesKey(*p, key) {
			return nil
		}
		return p
	}
	c.Email = text(c.Email)
	if !reasonShape.MatchString(string(c.Reason)) || sharesKey(string(c.Reason), key) {
		c.Reason = ""
	}
	c.Action = emailvalidation.Action(text(string(c.Action)))
	c.Account = optional(c.Account)
	c.Domain = optional(c.Domain)
	c.DidYouMean = optional(c.DidYouMean)
	c.MXRecord = optional(c.MXRecord)
	if c.SMTPProvider != nil && sharesKey(string(*c.SMTPProvider), key) {
		c.SMTPProvider = nil
	}
	c.ProcessedAt = text(c.ProcessedAt)
	c.RequestID = requestIDOf(c.RequestID, key)
	return &c
}

// guard is the transport under the SDK: the key goes to our one configured origin only, with our User-Agent.
type guard struct {
	origin string
	base   http.RoundTripper
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host != g.origin {
		if r.Body != nil {
			_ = r.Body.Close()
		}
		return nil, errors.New("email-validation: refusing to send the API key to another host")
	}
	r = r.Clone(r.Context())
	r.Header.Set("User-Agent", UserAgent)
	return g.base.RoundTrip(r)
}

// memo is one request's checks, so an address is sent once per request whoever asks (the middleware, a handler, a
// validator given the request's context).
type memo struct {
	mu   sync.Mutex
	seen map[memoEntryKey]*memoEntry
}

type memoKey struct{}

type memoEntryKey struct {
	ck    *Checker
	email string
}

type memoEntry struct {
	done chan struct{}
	o    *Outcome
}

// withMemo gives ctx a memo of its own, unless it has one.
func withMemo(ctx context.Context) context.Context {
	if m, _ := ctx.Value(memoKey{}).(*memo); m != nil {
		return ctx
	}
	return context.WithValue(ctx, memoKey{}, &memo{seen: map[memoEntryKey]*memoEntry{}})
}

// addressKey is the address two spellings share: A to Z in lower case before the last @, the domain in lower case. A
// domain that lower case could turn into another one is taken as typed, with a space after it.
func addressKey(address string) string {
	at := strings.LastIndex(address, "@") + 1
	name := strings.Map(func(r rune) rune {
		if r >= 'A' && r <= 'Z' {
			return r + 32
		}
		return r
	}, address[:at])
	domain := strings.ToLower(address[at:])
	// ToLower turns U+0130 into a plain i: another domain
	own := strings.ContainsAny(address[at:], "\u0130\u03c2") ||
		strings.IndexFunc(domain, func(r rune) bool { return unicode.Is(unicode.M, r) }) >= 0
	if own {
		return name + address[at:] + " "
	}
	return name + domain
}

func (m *memo) do(ck *Checker, email string, send func() *Outcome) *Outcome {
	k := memoEntryKey{ck, addressKey(email)}
	m.mu.Lock()
	e, ok := m.seen[k]
	if !ok {
		e = &memoEntry{done: make(chan struct{})}
		m.seen[k] = e
	}
	m.mu.Unlock()
	if !ok {
		// a panic in send (a Transport or Logger of yours) must not leave the others waiting for good
		defer func() {
			if e.o == nil {
				e.o = &Outcome{Skipped: SkipAPIError, Blocked: ck.failClosed}
				close(e.done)
			}
		}()
		o := send()
		e.o = o
		close(e.done)
	}
	<-e.done
	o := *e.o
	return &o
}

// messages are the sentences of a refusal, by its code: never the address, the key or our API's own error text. For
// other words, answer the refusal yourself (the middleware's OnBlocked).
var messages = map[string]string{
	"email_invalid":        "This address cannot receive email. Please check it for typos.",
	"email_disposable":     "Please use a permanent email address, not a disposable one.",
	"email_catch_all":      "We could not confirm that this address can receive email. Please use another address.",
	"email_unknown":        "We could not confirm that this address can receive email. Please try again or use another address.",
	"email_valid":          "Please use a different email address.",
	"email_refused":        "Please use a different email address.",
	"email_not_an_address": "Please enter a valid email address.",
	"email_unavailable":    "We could not check this address right now. Please try again in a moment.",
}

// BlockedError is a refused address: what the middleware answers with (as JSON, with StatusCode) and what a validator
// returns. Error() names the refusal's code only.
type BlockedError struct {
	// Field is the struct field a validator refused, "" for the middleware.
	Field string
	// Outcome is the check behind the refusal.
	Outcome *Outcome
	status  int
}

func newBlockedError(field string, o *Outcome, status int) *BlockedError {
	if status == 0 {
		status = http.StatusUnprocessableEntity
	}
	if o.Result == nil && o.Skipped != SkipNotAnAddress {
		status = http.StatusServiceUnavailable
	}
	return &BlockedError{Field: field, Outcome: o, status: status}
}

// Code is email_<status> for a refused result, email_refused for a valid one refused only for its action (Outcome has
// the whole result; do not show it to the person), email_not_an_address, or email_unavailable (fail closed).
func (e *BlockedError) Code() string {
	switch {
	case e.Outcome.actionOnly:
		return "email_refused"
	case e.Outcome.Result != nil:
		return "email_" + string(e.Outcome.Result.Status)
	case e.Outcome.Skipped == SkipNotAnAddress:
		return "email_not_an_address"
	}
	return "email_unavailable"
}

func (e *BlockedError) Error() string {
	if e.Field != "" {
		return "email-validation: " + e.Field + ": " + e.Code()
	}
	return "email-validation: " + e.Code()
}

// StatusCode is the HTTP status of the refusal: 422 (or the middleware's StatusCode), 503 when failing closed.
func (e *BlockedError) StatusCode() int { return e.status }

// MarshalJSON writes {"error":{"code","message","status","did_you_mean"}}; status is null with the code email_refused.
func (e *BlockedError) MarshalJSON() ([]byte, error) {
	type body struct {
		Code       string                  `json:"code"`
		Message    string                  `json:"message"`
		Status     *emailvalidation.Status `json:"status"`
		DidYouMean *string                 `json:"did_you_mean"`
	}
	b := body{Code: e.Code(), Message: messages[e.Code()]}
	if b.Message == "" {
		b.Message = messages["email_invalid"]
	}
	if r := e.Outcome.Result; r != nil {
		if !e.Outcome.actionOnly {
			b.Status = &r.Status
		}
		b.DidYouMean = r.DidYouMean
	}
	return json.Marshal(struct {
		Error body `json:"error"`
	}{b})
}
