# Changelog

## [1.1.4] - 2026-12-31

- Security fixes. Please update to 1.1.4.
- It takes our Go SDK v1.3.1 from the Go module proxy, which was v1.2.0 before.

## [1.1.3] - 2026-12-28

- Security fixes. Please update to 1.1.3.
- It takes our Go SDK v1.2.0 from the Go module proxy, which was v1.1.0 before.

## [1.1.2] - 2026-12-24

- Security fixes. Please update to 1.1.2.

## [1.1.1] - 2026-12-23

- Without our API key your program starts now: `New` returns a `Checker` that checks nothing, and logs one warning
  line. Every address goes on, or is answered 503 with `FailClosed`; the outcome says `Skipped: "missing_key"`. Before,
  `New` returned an error.

## [1.1.0] - 2026-12-22

- New setting `StopOnRemove` in `Config`: also refuses every address whose result has the action `remove`, whatever its
  status and whatever `Block` says. A known spam trap or complainer is `valid` with the action `remove`; the person gets
  the code `email_refused` and a neutral sentence. An `unknown` result is never refused by it. It is off unless you set
  it, so an update alone refuses nobody else. To turn it on: `evfiber.New(evfiber.Config{StopOnRemove: true})`, as the
  quickstart now does.
- Within one request, two spellings of one address that differ only in capital letters are one check.

## [1.0.3] - 2026-12-22

- Shorter texts. No change to the middleware's behaviour.

## [1.0.2] - 2026-12-22

- Security fixes. Please update to 1.0.2. The module now requires Fiber v3.8.0 (was v3.7.0), with the fasthttp v1.83.0 and
  the other versions it asks for. In an app with an older Fiber v3, run `go get github.com/gofiber/fiber/v3@v3.8.0`. No
  change to the middleware's behaviour.

## [1.0.1] - 2026-12-06

- `ck.Refused(c, email)` stores its outcome in the locals, so `FromContext` after it describes the address the
  handler bound (an XML body that passes now reads as checked).

## [1.0.0] - 2026-12-05

- `evfiber.New(Config)`, a `Checker` on the Go SDK: one `POST /v1/validate` per address (5 s on our side, 8 s
  wait), never retried; refuses only `invalid` by default (`Block`); fails open (`FailClosed` to refuse with 503); a
  pause after a 429 or 503; the key only to the US or EU host; one warning line per check not made, never the address
  or the key.
- `ck.Middleware()` / `ck.MiddlewareWithConfig(cfg)` for Fiber v3: the address read as Fiber's readers read it
  (fasthttp's query and post args, a JSON object body whatever its `Content-Type`, Fiber's multipart form), two
  different values refused, or from `GetEmail`; 422 `{"error":{…}}` on a refusal; an unreadable multipart form lets
  the request go on (503 with `FailClosed`); the outcome in the locals under a key of our own (`FromContext`), and one
  request per address per request (also for `ck.Check(c, …)`).
- `ck.Refused(c, email)`: the bound address re-checked after `c.Bind().Body()` (free behind the middleware), for the
  bodies only the binders decode (XML, CBOR, MsgPack, custom binders).
