// Package evfiber checks the email address of a Fiber request with the email-validation.org API, before your
// handler runs: a middleware for Fiber v3.
//
// By default only a definite invalid address is refused (Config.Block), and a check that cannot be made (our API
// slow, down, out of credits, rate limited) lets the request go on (fail open). One POST /v1/validate per address,
// never retried; the middleware puts the outcome in the context's locals, so the handler can use the result without
// a second call.
//
//	ck, err := evfiber.New(evfiber.Config{StopOnRemove: true}) // the API key from EV_API_KEY
//	if err != nil {
//		log.Fatal(err)
//	}
//	app := fiber.New()
//	app.Post("/signup", ck.Middleware(), signup) // Fiber runs a route's handlers in the order given
package evfiber

import (
	"strings"

	"github.com/gofiber/fiber/v3"
	"github.com/valyala/fasthttp"
)

// Version is this package's version.
const Version = "1.1.4"

const platform = "fiber"

// outcomeKey is the c.Locals key of the check's *Outcome (see FromContext): a type of ours, so no other middleware's
// locals can collide with it.
type outcomeKey struct{}

// MiddlewareConfig says where the middleware finds the address and how it refuses. The zero value reads the
// body's "email" field and refuses with 422.
type MiddlewareConfig struct {
	// Field is the field holding the address: a top-level field of a JSON object body, a field of a url-encoded or
	// multipart form, or a query parameter (names match without regard to case); every value Fiber's readers could
	// take must agree. Default "email".
	Field string
	// Query reads Field from the query string only, never the body.
	Query bool
	// GetEmail finds the address yourself (a path parameter, a nested field); it replaces Field and Query. An error
	// counts as no address.
	GetEmail func(c fiber.Ctx) (string, error)
	// StatusCode is the HTTP status of a refusal, 400 to 499. Default 422. Failing closed is always 503.
	StatusCode int
	// OnBlocked answers a refusal yourself instead of the default JSON body; the next handler does not run. Its
	// error goes to Fiber's ErrorHandler (which answers anything but a *fiber.Error with 500).
	OnBlocked func(c fiber.Ctx, err *BlockedError) error
}

// Middleware checks the body's "email" field: Middleware() is MiddlewareWithConfig(MiddlewareConfig{}).
func (ck *Checker) Middleware() fiber.Handler { return ck.MiddlewareWithConfig(MiddlewareConfig{}) }

// MiddlewareWithConfig checks the address before the next handler runs. No address lets the request go on (your own
// validation decides); a refused one is answered with StatusCode and {"error":{"code","message","status",
// "did_you_mean"}}. c.Context() and c itself carry the check afterwards, so ck.Check(c.Context(), sameAddress) (or
// ck.Check(c, sameAddress)) in the handler sends nothing more. It panics at start-up for a StatusCode outside 400 to
// 499.
func (ck *Checker) MiddlewareWithConfig(mc MiddlewareConfig) fiber.Handler {
	if mc.StatusCode != 0 && (mc.StatusCode < 400 || mc.StatusCode > 499) {
		panic("evfiber: MiddlewareConfig.StatusCode must be 400 to 499")
	}
	field := mc.Field
	if field == "" {
		field = "email"
	}
	return func(c fiber.Ctx) error {
		ctx := withMemo(c.Context())
		c.SetContext(ctx)
		// also in the locals, which c.Value reads: ck.Check(c, …) finds the memo as ck.Check(c.Context(), …) does
		c.Locals(memoKey{}, ctx.Value(memoKey{}))
		var value string
		var f found
		if mc.GetEmail != nil {
			if v, err := mc.GetEmail(c); err == nil {
				value, f = v, foundOne
			}
		} else {
			value, f = emailFromFiber(c, field, mc.Query)
		}
		var o *Outcome
		switch f {
		case foundNone:
			o = &Outcome{Skipped: SkipMissing}
		case foundMalformed:
			o = ck.notAnAddress()
		case foundUnsure:
			o = ck.unsure()
		case foundUnreadable:
			o = ck.unreadable()
			if value != "" && !o.Blocked {
				o = ck.Check(ctx, strings.Clone(value))
			}
		default:
			// a copy: Fiber reuses the bytes behind its strings once the handler returns
			o = ck.Check(ctx, strings.Clone(value))
		}
		c.Locals(outcomeKey{}, o)
		if !o.Blocked {
			return c.Next()
		}
		be := newBlockedError("", o, mc.StatusCode)
		if mc.OnBlocked != nil {
			return mc.OnBlocked(c, be)
		}
		return c.Status(be.StatusCode()).JSON(be)
	}
}

// Refused checks the address the handler bound, under the request's context (free when the middleware checked the
// same address), and answers a refusal as the middleware does (422, or 503 failing closed). True means it answered:
// return nil. Use it after c.Bind().Body(), which also decodes bodies the middleware does not read (XML, and CBOR,
// MsgPack or a custom binder when configured), so that the address the handler uses is always the one checked. Its
// outcome replaces the one in the locals, so FromContext then describes the address the handler bound.
func (ck *Checker) Refused(c fiber.Ctx, email string) bool {
	o := ck.Check(c.Context(), strings.Clone(email))
	c.Locals(outcomeKey{}, o)
	if !o.Blocked {
		return false
	}
	be := newBlockedError("", o, 0)
	_ = c.Status(be.StatusCode()).JSON(be)
	return true
}

// FromContext is the outcome stored in c's locals: ck.Refused's when the handler called it, else the middleware's,
// if it ran.
func FromContext(c fiber.Ctx) (*Outcome, bool) {
	o, ok := c.Locals(outcomeKey{}).(*Outcome)
	return o, ok && o != nil
}

// emailFromFiber gathers every value of field that Fiber's own readers could hand the handler, read the way they
// read it, and finds one address only when they all agree (request.go's rules: names without regard to case, blank
// values none, two different addresses unsure):
//
//   - the query string, through fasthttp's QueryArgs (c.Query, Bind().Query(), and c.FormValue, which looks there
//     first); a pair with a bad escape or a ";" is kept as fasthttp keeps it;
//   - unless query: a body whose first byte after white space is "{", read as a JSON object whatever its
//     Content-Type says (Bind().JSON() decodes any body; Bind().Body() cuts the type at a space or ";"), after
//     Fiber's own decompression (c.Body()); a url-encoded form through fasthttp's PostArgs (Bind().Form(),
//     c.FormValue); a multipart form through Fiber's c.MultipartForm().
//
// Fiber holds the whole body already (its BodyLimit), and reading it leaves it there. Another kind of body (XML,
// CBOR, …) is not read: the handler re-checks the bound value (Refused).
func emailFromFiber(c fiber.Ctx, field string, query bool) (string, found) {
	req := c.Request()
	all := appendArgs(nil, req.URI().QueryArgs(), field)
	if query {
		return pick(all, foundNone)
	}
	if c.IsMultipart() {
		form, err := c.MultipartForm()
		if err != nil || form == nil {
			// a JSON object under this type: Bind().JSON() does not look at the type
			values, rest := jsonValues(requestBody(c), field)
			if len(values) == 0 && rest == foundNone {
				return unreadable(all)
			}
			return pick(append(all, values...), rest)
		}
		return pick(appendValues(all, form.Value, field), foundNone)
	}
	values, rest := jsonValues(requestBody(c), field)
	all = append(all, values...)
	all = appendArgs(all, req.PostArgs(), field)
	return pick(all, rest)
}

// appendArgs adds the non-blank values of field in fasthttp's args (keys matched without regard to case), copied:
// fasthttp reuses its bytes.
func appendArgs(all []string, args *fasthttp.Args, field string) []string {
	for k, v := range args.All() {
		if strings.EqualFold(string(k), field) && strings.TrimSpace(string(v)) != "" {
			all = append(all, string(v))
		}
	}
	return all
}

// requestBody is c.Body() (decompressed as Fiber's readers get it) without its side effect: on a body Fiber cannot
// decode, c.Body() sets the response's status (415, 413 or 501), which would outlive a handler that never reads the
// body. Fiber's readers cannot get an address from such a body either.
func requestBody(c fiber.Ctx) []byte {
	res := c.Response()
	status, empty := res.StatusCode(), len(res.Body()) == 0
	b := c.Body()
	if res.StatusCode() != status {
		res.SetStatusCode(status)
		if empty {
			res.ResetBody()
		}
		return nil
	}
	return b
}
