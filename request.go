// The address in a request: emailFromRequest reads a net/http request (Gin and Echo hand one over), and its JSON and
// form readers serve Fiber too. The same file in our Gin, Echo and Fiber packages apart from its package clause.

package evfiber

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// maxBody is the most of a JSON or url-encoded body the middleware reads to find the address; a longer one is
// unreadable (it reaches the handler whole).
const maxBody = 1 << 20

// found is what reading a request gave.
type found int

const (
	foundNone found = iota
	foundOne
	// a field that is there but holds no address (a number, an object without one, two different words)
	foundMalformed
	// more than one address, or an address inside an array or object: nobody knows which one the handler takes
	foundUnsure
	// a body that may hold the address but could not be read: over maxBody, a read error, a broken multipart form. An
	// address from the query string may come with it
	foundUnreadable
)

// emailFromRequest gathers every value of field that the frameworks' own readers could hand the handler, and finds
// one address only when they all agree:
//
//   - the query string, which Gin's form binding, Echo's Bind (GET, DELETE, HEAD) and both frameworks' form readers
//     (c.Query, FormValue, req.Form) see; a pair with a bad escape is dropped and the good ones kept, as net/http does;
//   - unless query: a body whose first byte after white space is "{", read as a JSON object whatever its
//     Content-Type says (Gin's ShouldBindJSON decodes any body; the binders pick JSON by a looser rule than
//     mime.ParseMediaType); a url-encoded form, parsed by net/http itself on a copy (FormValue, PostForm, the
//     binders: the same pairs) where it reads the body as one (readAs); a multipart form, parsed into
//     r.MultipartForm (maxMemory bytes in memory, the rest in temporary files), where the binders read it.
//
// Field names match without regard to case, as the binders do. Values that are blank count as none, and so do values
// without an "@" beside an address. Two different addresses are foundUnsure (the binder would pick one of them, maybe
// unchecked), the same one twice, or with other white space around it, is that address. A
// JSON or url-encoded body stays readable afterwards, as if nobody had read it. A body of another kind (XML, YAML,
// …) is not read: a handler binding those re-checks the bound value (free under the request's memo).
func emailFromRequest(r *http.Request, field string, query bool, maxMemory int64) (string, found) {
	var all []string
	rest := foundNone
	all = appendValues(all, r.URL.Query(), field)
	if query {
		return pick(all, rest)
	}
	form, multi := readAs(r)
	if multi {
		if r.MultipartForm == nil {
			// a JSON object under this type, or in front of the form: the JSON binders do not look at the type
			var values []string
			b, st := peekBody(r, false)
			if st == bodyRead {
				values, rest = jsonValues(b, field)
			}
			all = append(all, values...)
			// its error may be the query string's alone (a bad pair): the form is there then, for the handler too
			_ = r.ParseMultipartForm(maxMemory)
			if r.MultipartForm == nil {
				if len(values) == 0 && rest == foundNone {
					return unreadable(all)
				}
				// read as a form in vain: whole again for the reader that takes the JSON
				r.Body = &rebody{Reader: bytes.NewReader(b), closer: r.Body}
				return pick(all, rest)
			}
		}
		return pick(appendValues(all, r.MultipartForm.Value, field), rest)
	}
	b, st := peekBody(r, form)
	if st == bodyUnreadable {
		return unreadable(all)
	}
	if st == bodyRead {
		var values []string
		values, rest = jsonValues(b, field)
		all = append(all, values...)
	}
	switch {
	case r.PostForm != nil:
		// someone parsed the form before us: the handler's readers use what they found
		all = appendValues(all, r.PostForm, field)
	case form && st == bodyRead:
		cp := *r
		cp.Body = io.NopCloser(bytes.NewReader(b))
		cp.Form, cp.PostForm, cp.MultipartForm = nil, nil, nil
		_ = cp.ParseForm() // the pairs before and after a bad one count, as FormValue and PostForm ignore its error
		all = appendValues(all, cp.PostForm, field)
	}
	return pick(all, rest)
}

// readAs says how net/http itself reads the body of a request like r (as a url-encoded form, as a multipart form): it is
// asked with a body of ours. Its rules for a broken Content-Type differ from mime.ParseMediaType's and between Go's
// versions, so they are not repeated here.
func readAs(r *http.Request) (form, multi bool) {
	probe := http.Request{Method: r.Method, URL: &url.URL{}, Header: r.Header, Body: io.NopCloser(strings.NewReader("ev=1"))}
	err := probe.ParseMultipartForm(1 << 10)
	return probe.PostForm.Get("ev") == "1", !errors.Is(err, http.ErrNotMultipart)
}

// appendValues adds the non-blank values of field (keys matched without regard to case).
func appendValues(all []string, values map[string][]string, field string) []string {
	for k, vs := range values {
		if strings.EqualFold(k, field) {
			for _, v := range vs {
				if strings.TrimSpace(v) != "" {
					all = append(all, v)
				}
			}
		}
	}
	return all
}

// pick is the one address among the values, or why there is none; rest is what a JSON field that is no string gave.
func pick(all []string, rest found) (string, found) {
	if rest == foundUnsure {
		return "", foundUnsure
	}
	address, word, words := "", "", false
	for _, v := range all {
		v = strings.TrimSpace(v)
		switch {
		case !strings.Contains(v, "@"):
			words = words || (word != "" && v != word)
			word = v
		case address != "" && v != address:
			return "", foundUnsure
		default:
			address = v
		}
	}
	switch {
	case address != "":
		return address, foundOne
	case rest == foundMalformed || words:
		return "", foundMalformed
	case word != "":
		return word, foundOne
	}
	return "", foundNone
}

// unreadable is a request whose body could not be read; the address its other places hold comes with it, if there is one.
func unreadable(all []string) (string, found) {
	v, f := pick(all, foundNone)
	if f == foundUnsure {
		return "", foundUnsure
	}
	if !strings.Contains(v, "@") {
		v = ""
	}
	return v, foundUnreadable
}

// jsonValues are the string values of field in a JSON object (keys matched without regard to case, as encoding/json
// does); null and blank count as none, any other value is foundUnsure when it holds an "@", else foundMalformed. A body
// that is not one JSON object gives none: the binder refuses it too.
func jsonValues(b []byte, field string) (values []string, rest found) {
	if first, ok := firstNonSpace(b); !ok || first != '{' {
		return nil, foundNone
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, foundNone
	}
	var raws []json.RawMessage
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, foundNone
		}
		key, _ := t.(string)
		var raw json.RawMessage
		if err := dec.Decode(&raw); err != nil {
			return nil, foundNone
		}
		if strings.EqualFold(key, field) {
			raws = append(raws, raw)
		}
	}
	// a body cut short is not an object (the binder refuses it too); before Go 1.27, More() is false at its end
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, foundNone
	}
	for _, raw := range raws {
		if string(raw) == "null" {
			continue
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			// "@", also as JSON may write it
			if bytes.Contains(raw, []byte("@")) || bytes.Contains(raw, []byte(`\u0040`)) {
				return nil, foundUnsure
			}
			rest = foundMalformed
			continue
		}
		if strings.TrimSpace(s) != "" {
			values = append(values, s)
		}
	}
	return values, rest
}

// firstNonSpace is the first byte of b after JSON's white space.
func firstNonSpace(b []byte) (byte, bool) {
	for _, c := range b {
		switch c {
		case ' ', '\t', '\r', '\n':
			continue
		}
		return c, true
	}
	return 0, false
}

type bodyState int

const (
	// no body, or one that is neither a JSON object nor a url-encoded form: nothing to read
	bodyOther bodyState = iota
	// b holds the whole body
	bodyRead
	// over maxBody, or a read error, in a body that may hold the address
	bodyUnreadable
)

// peekBody reads up to maxBody bytes of the body and puts them back in front of the rest, so the next reader gets
// the body whole. Unless form, it stops as soon as the first byte after white space shows the body is not a JSON
// object.
func peekBody(r *http.Request, form bool) ([]byte, bodyState) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, bodyOther
	}
	orig := r.Body
	lim := io.LimitReader(orig, maxBody+1)
	var buf bytes.Buffer
	chunk := make([]byte, 32<<10)
	st := bodyRead
	known := form // whether the body is known to be a form or a JSON object
	seen := 0     // how much of buf is white space, never looked at again
	for {
		n, err := lim.Read(chunk)
		buf.Write(chunk[:n])
		if err == io.EOF {
			break
		}
		if err != nil {
			st = bodyUnreadable
			break
		}
		if !known {
			first, ok := firstNonSpace(buf.Bytes()[seen:])
			if ok && first != '{' {
				st = bodyOther
				break
			}
			known, seen = ok, buf.Len()
		}
	}
	b := buf.Bytes()
	r.Body = &rebody{Reader: io.MultiReader(bytes.NewReader(b), orig), closer: orig}
	if st == bodyRead && len(b) > maxBody {
		st = bodyUnreadable
	}
	if st == bodyUnreadable && !form {
		// a read error before any byte that says what the body is: it may hold the address
		if first, ok := firstNonSpace(b); ok && first != '{' {
			st = bodyOther
		}
	}
	return b, st
}

type rebody struct {
	io.Reader
	closer io.Closer
}

func (b *rebody) Close() error { return b.closer.Close() }
