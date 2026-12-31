# email-validation.org for Fiber

A [Fiber](https://gofiber.io/) v3 middleware that checks the email address of a request with the
[email-validation.org](https://email-validation.org/) API before your handler runs. **By default only a definite
`invalid` address is refused**; `disposable`, `catch_all`, `unknown` and `valid` go through unless you list them.
**If our API is slow, down, out of credits or rate limited, the request goes on** (fail open), and the handler can see
why. One `POST /v1/validate` per address, never retried and never batched.

Go 1.26 or later (Fiber v3's own minimum), Fiber v3 (v3.8.0 or later: `go.mod` asks for v3.8.0; Fiber v2 is not
supported: v3 made `fiber.Ctx` an interface). The API calls go through our Go SDK
(`email-validation.org/go/emailvalidation` v1.3.1), which uses Go's `net/http` client, not fasthttp's. fasthttp v1.83.0
(Fiber's own) is required directly: the middleware reads the request with its args. Not yet tried in a real production
app.

**Have a Fiber v3 older than v3.8.0? Update it: `go get github.com/gofiber/fiber/v3@v3.8.0`.** Older versions have
[published weaknesses](https://github.com/gofiber/fiber/security/advisories) of high severity, in Fiber itself and not
in this module.

## Install

In your app's module (the folder that holds its `go.mod`):

```bash
go get email-validation.org/go/evfiber
```

Setup guide: https://email-validation.org/docs/guides/fiber/. After you write the code below, `go mod tidy` records what it imports.

## Quick start

```go
package main

import (
	"log"

	"email-validation.org/go/evfiber"
	"github.com/gofiber/fiber/v3"
)

type signup struct {
	Email string `json:"email" form:"email"`
}

func main() {
	ck, err := evfiber.New(evfiber.Config{StopOnRemove: true}) // the API key from EV_API_KEY
	if err != nil {
		log.Fatal(err)
	}
	app := fiber.New()
	// Fiber runs a route's handlers in the order given: the middleware first
	app.Post("/signup", ck.Middleware(), func(c fiber.Ctx) error {
		var form signup
		if err := c.Bind().Body(&form); err != nil { // the body is still there after the middleware
			return err
		}
		if ck.Refused(c, form.Email) { // the address you bound, checked: free, as the middleware checked it already
			return nil
		}
		o, _ := evfiber.FromContext(c) // the check's outcome: the result, or why there is none
		return c.Status(fiber.StatusCreated).JSON(fiber.Map{"created": true, "checked": o.Result != nil})
	})
	log.Fatal(app.Listen(":8080"))
}
```

Create a key on the [API keys page](https://email-validation.org/app/api-keys/) (the default permission **Validate
addresses** is enough; a daily credit cap is wise) and start the app with it in the environment, never in code:
`EV_API_KEY=… go run .`. The free test addresses cost no credit and contact no mail server:

```bash
curl -s localhost:8080/signup -H 'content-type: application/json' -d '{"email":"accepted@sandbox.email-validation.org"}'
# {"checked":true,"created":true}
curl -s localhost:8080/signup -H 'content-type: application/json' -d '{"email":"no_mailbox@sandbox.email-validation.org"}'
# {"error":{"code":"email_invalid","message":"This address cannot receive email. Please check it for typos.","status":"invalid","did_you_mean":null}}
```

The second answers with HTTP 422, and the handler does not run. The example's handler sends no mail. On a route whose
handler mails the address (a welcome, a verification), send it only the refused test addresses: one that passes
reaches the handler, and its mail would go to a domain that receives no mail.

## Settings (`evfiber.Config`)

| Field | Default | What it does |
| --- | --- | --- |
| `APIKey` | `EV_API_KEY` | Your secret key. Without one your program starts all the same, but nothing is checked: every address goes on (503 with `FailClosed`), the outcome says `Skipped: "missing_key"`, and `New` logs one warning line. |
| `EU` | `false` | Checks go to `https://api-eu.email-validation.org` (EU data residency; the same key and credits). |
| `Block` | `[invalid]` | The statuses that refuse an address. `[]emailvalidation.Status{}` refuses none. An `unknown` result our side could not finish (reason `timeout` or `internal_error`) never refuses. |
| `StopOnRemove` | `false` | `true`, as in the quickstart, also refuses every result whose action is `remove`, whatever its status and whatever `Block` says: a known spam trap or complainer is `valid` with `remove`. An `unknown` result is never refused by it. |
| `FailClosed` | `false` | Refuse with 503 `email_unavailable` when the check cannot be made. |
| `ServerTimeout` | 5 | Seconds our API may spend on the check, 5 to 15. |
| `Timeout` | 8 s | How long to wait for our answer (`ServerTimeout` + 3 s when that is more), so a slow check comes back `unknown` (free) instead of failing open. |
| `HTTPClient` | ours | Only its `Transport` is used (a proxy, your TLS settings), under ours: the key goes only to our two API hosts, with this package's `User-Agent`, and redirects are never followed. |
| `Logger` | `slog.Default()` | One warning line per check that could not be made, with our error code, the HTTP status and our request id; never the address or the key. `slog.New(slog.DiscardHandler)` logs nothing. |

`New` checks these once at start-up and returns an error for a mistake (a key with a space in it, an unknown status, a
timeout out of range), instead of letting requests through unchecked. Create the `Checker` once and share it.

## The middleware

`ck.Middleware()` reads the `email` field everywhere Fiber's own readers (`c.Bind()`, `c.FormValue()`, `c.Query()`)
could take it from, the way they read it: the query string (fasthttp's query args, which `c.FormValue()` looks at
first); a top-level field of a JSON object body, whatever its `Content-Type` says (`Bind().JSON()` decodes any body),
after Fiber's own decompression; a field of a url-encoded form (fasthttp's post args) or of a multipart form (Fiber's
`c.MultipartForm()`). Names match without regard to case. When these places hold two different addresses (one in the
query string, one in the body, say), the request is refused as not an address: a reader would pick one of them, maybe
the one not checked. Per route, before the handler (`app.Post(path, ck.Middleware(), handler)`), per group, or
app-wide with `app.Use`. `ck.MiddlewareWithConfig(cfg)` takes:

- `Field`: another field name; `Query: true` reads it from the query string only, never the body;
- `GetEmail func(c fiber.Ctx) (string, error)`: find it yourself (`c.Params("email")`, a nested field, a lookup); an
  error counts as no address;
- `StatusCode`: the status of a refusal, 400 to 499 (default 422; failing closed is always 503);
- `OnBlocked func(c fiber.Ctx, err *evfiber.BlockedError) error`: answer a refusal yourself (`err.Code()`,
  `err.Outcome.Result`; `c.Status(err.StatusCode()).JSON(err)` is the default answer); the next handler does not run.
  A returned error goes to Fiber's `ErrorHandler`, which answers anything but a `*fiber.Error` with 500.

What happens:

- **No address** (absent, `null`, blank, or a body of a kind the middleware does not read, such as XML): the request
  goes on, nothing is sent; your own validation decides. `FromContext` says `Skipped: "missing"`.
- **Not an address** (a number, over 254 bytes, not shaped `x@y`): refused with `email_not_an_address`, nothing sent
  (when `invalid` is in `Block`, or with `StopOnRemove`).
- **More than one address**, or an address in an array or object: refused the same way, unless `Block` is empty and
  `StopOnRemove` is off. A blank value, or a word without an `@`, beside an address does not count.
- **A result whose status is in `Block`**, or whose action is `remove` with `StopOnRemove`: refused with
  `email_<status>`, the status and our `did_you_mean`. A `valid` address refused only for its action gets the code
  `email_refused`, no status and "Please use a different email address.". `err.Outcome.Result` has the whole result for
  your own code: do not show it to the person.
- **No result** (timeout, no connection, 429/503, any error answer): the request goes on, or 503 with `FailClosed`.
  After a 429 or 503 no check is sent for its `Retry-After` (30 s without one, at most 300 s).
- **A multipart form it cannot read**: the request goes on with one warning line, or 503 with `FailClosed`.
  `FromContext` says `Skipped: "unreadable"`. Where it goes on, an address in the query string is still checked.

Fiber holds the whole body already (up to its `BodyLimit`, 4 MiB by default), so reading it takes nothing away from
`c.Bind()`, `c.Body()` or `c.FormValue()` afterwards. With `Config.StreamRequestBody`, the middleware's read buffers
the stream (up to `BodyLimit`), so a handler that reads `c.Request().BodyStream()` itself gets nothing: put the
middleware only on routes that bind. A multipart form is parsed by Fiber's own `c.MultipartForm()`. A body Fiber
cannot decompress (an unknown `Content-Encoding`) holds no address for the middleware, and it leaves the response
status alone.

**Re-check the address you bind.** `c.Bind().Body()` also decodes XML (and CBOR, MsgPack or a custom binder when you
configure one), which the middleware does not read. So after binding, call `ck.Refused(c, form.Email)`, as the quick
start does: it checks the bound address under the request's context (free: no second request when the middleware
checked the same address), answers a refusal as the middleware does (422, or 503 failing closed) and returns true,
and the handler returns nil. That way the address your handler uses is always the one checked, and `FromContext`
then holds that check's outcome. Binding with
`c.Bind().JSON()` or `c.Bind().Form()` only reads what the middleware reads, but the re-check costs nothing.

**Where to put it:** after the steps that may refuse a request for free (auth, rate limits), only on the routes where
an address is entered (sign-up, invitations, contact forms). A completed check costs a credit; `unknown` results are
free.

**The outcome** (`evfiber.FromContext(c)`, from `c.Locals`): `Result` (our full result: status, reason,
`did_you_mean`, …) or `Skipped` (why there is none) and `Err` (the SDK's error: our code and request id). In the
handler, `ck.Check(c.Context(), sameAddress)` (or `ck.Check(c, sameAddress)`: the middleware puts its memo in the
locals too) reuses the middleware's check instead of sending it again.

## Licence

Licence: MIT (see `LICENSE`).

Copyright Email Validation LLC.
