// Copyright (C) 2015 The Gravitee team (http://gravitee.io)
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//         http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package fileref resolves @file: references in request bodies.
//
// A string value of exactly the form "@file:<path>" in a JSON or YAML body
// read with -f (or a --*-file configuration flag) is replaced by the content
// of that file, trailing newlines removed. The path is relative to the
// current directory or absolute. The file must be a regular file reached
// directly (not a symlink), at most MaxBytes, and valid UTF-8.
//
// The substituted value is a secret: it is registered with the known-secrets
// scrubber before any request, plans and dry-run bodies mask it (Mask*), and
// errors name only the JSON pointer of the field and the path, never the
// content. An agent can write {"resolverParameter":"@file:jwt-secret.txt"}
// without ever reading the secret.
package fileref

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/redact"
)

// Prefix marks a value to read from a file.
const Prefix = "@file:"

// MaxBytes caps a referenced file.
const MaxBytes = 64 << 10

// HelpSentence documents the feature in the help of every command that takes
// a -f body; it is shared so the wording stays the same everywhere.
const HelpSentence = `A string value "@file:<path>" in the body is replaced by that file's content ` +
	`(a secret: never printed; an owner-only (chmod 600) regular UTF-8 file of at most 64 KiB below the current directory, no symlink, no hidden or ".." segment).`

// ShortHelp is HelpSentence for the short (agent) help.
const ShortHelp = `-f body: a value "@file:<path>" is read from that file (0600, below the current directory; a secret, never printed).`

// resolved holds every value substituted in this process, so plans and
// dry-run bodies can mask them whatever their length or field name.
var resolved = struct {
	values map[string]bool
	mu     sync.RWMutex
}{values: map[string]bool{}}

func remember(v string) {
	resolved.mu.Lock()
	resolved.values[v] = true
	resolved.mu.Unlock()

	redact.RegisterKnown(v)
}

// Reset forgets every substituted value (tests only).
func Reset() {
	resolved.mu.Lock()
	defer resolved.mu.Unlock()

	resolved.values = map[string]bool{}
}

func values() []string {
	resolved.mu.RLock()
	defer resolved.mu.RUnlock()

	out := make([]string, 0, len(resolved.values))
	for v := range resolved.values {
		out = append(out, v)
	}

	return out
}

// IsRef reports whether s is an @file: reference.
func IsRef(s string) bool {
	return strings.HasPrefix(s, Prefix)
}

// Resolve replaces every @file: string in v (a decoded JSON or YAML value:
// maps, slices, strings) in place and returns the result, which differs from
// v only when v itself is a reference. An error is exit 7 and names the JSON
// pointer of the field.
func Resolve(v any) (any, error) {
	return resolve(v, "")
}

func resolve(v any, ptr string) (any, error) {
	switch t := v.(type) {
	case string:
		if !IsRef(t) {
			return v, nil
		}

		return readRef(ptr, strings.TrimPrefix(t, Prefix))
	case map[string]any:
		for k, c := range t {
			n, err := resolve(c, ptr+"/"+escape(k))
			if err != nil {
				return nil, err
			}

			t[k] = n
		}
	case []any:
		for i, c := range t {
			n, err := resolve(c, ptr+"/"+strconv.Itoa(i))
			if err != nil {
				return nil, err
			}

			t[i] = n
		}
	}

	return v, nil
}

// ResolveJSON resolves the references in a JSON document and returns it
// re-encoded; a document without one is returned unchanged, byte for byte.
func ResolveJSON(data []byte) ([]byte, error) {
	if !bytes.Contains(data, []byte("file:")) {
		return data, nil
	}

	var doc any

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	if err := dec.Decode(&doc); err != nil {
		return data, nil //nolint:nilerr // not JSON: the caller reports it
	}

	if !hasRef(doc) {
		return data, nil
	}

	doc, err := Resolve(doc)
	if err != nil {
		return nil, err
	}

	return encode(doc)
}

func hasRef(v any) bool {
	switch t := v.(type) {
	case string:
		return IsRef(t)
	case map[string]any:
		for _, c := range t {
			if hasRef(c) {
				return true
			}
		}
	case []any:
		for _, c := range t {
			if hasRef(c) {
				return true
			}
		}
	}

	return false
}

func encode(v any) ([]byte, error) {
	var buf bytes.Buffer

	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)

	if err := enc.Encode(v); err != nil {
		return nil, clierr.Invalid("the body cannot be encoded as JSON after its @file: references were read")
	}

	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// escape encodes a JSON pointer token (RFC 6901).
func escape(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "~", "~0"), "/", "~1")
}

var errNotRegular = errors.New("not a regular file")

// confinement is why a cleaned reference path may not be read, or "": it
// must be relative, stay below the current directory (no '..', no symbolic
// link in a parent directory that leads out of it) and name no hidden file
// or directory.
func confinement(clean string) string {
	if filepath.IsAbs(clean) || filepath.VolumeName(clean) != "" {
		return "is not a path relative to the current directory"
	}

	for _, seg := range strings.Split(filepath.ToSlash(clean), "/") {
		if seg == ".." {
			return "leaves the current directory"
		}

		if strings.HasPrefix(seg, ".") && seg != "." {
			return "names a hidden file or directory"
		}
	}

	cwd, err := os.Getwd()
	if err != nil {
		return "cannot be checked against the current directory"
	}

	root, err := filepath.EvalSymlinks(cwd)
	if err != nil {
		return "cannot be checked against the current directory"
	}

	dir, err := filepath.EvalSymlinks(filepath.Dir(filepath.Join(cwd, clean)))
	if err != nil {
		return "cannot be read"
	}

	if rel, err := filepath.Rel(root, dir); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "leaves the current directory"
	}

	return ""
}

func readRef(ptr, path string) (string, error) {
	where := ptr
	if where == "" {
		where = "/"
	}

	fail := func(why string) (string, error) {
		return "", clierr.Invalid("the @file: reference at %s (%s) %s", clierr.Sanitize(where), clierr.Sanitize(path), why).
			WithHint("point it at a regular UTF-8 file of at most 64 KiB under the current directory, readable by its owner only (chmod 600), by a relative path with no hidden or '..' segment")
	}

	if path == "" {
		return fail("names no file")
	}

	clean := filepath.Clean(path)

	// A body may come from someone else (an export, a pull request): a
	// reference reads only an owner-only file below the current directory,
	// so it can never send a file such as ~/.ssh/id_rsa or a hidden .env to
	// the server.
	if why := confinement(clean); why != "" {
		return fail(why)
	}

	st, err := os.Lstat(clean)

	switch {
	case err != nil:
		return fail("cannot be read")
	case st.Mode()&os.ModeSymlink != 0:
		return fail("is a symlink")
	case !st.Mode().IsRegular():
		return fail("is not a regular file")
	case st.Size() > MaxBytes:
		return fail("is larger than 64 KiB")
	case st.Mode().Perm()&0o077 != 0:
		return fail("is readable by others than its owner (chmod 600 it)")
	}

	data, err := readRegular(clean, st)
	if err != nil {
		if errors.Is(err, errNotRegular) {
			return fail("changed while it was read")
		}

		return fail("cannot be read")
	}

	if len(data) > MaxBytes {
		return fail("is larger than 64 KiB")
	}

	if !utf8.Valid(data) {
		return fail("is not valid UTF-8")
	}

	v := strings.TrimRight(string(data), "\r\n")
	if v == "" {
		return fail("is empty")
	}

	remember(v)

	return v, nil
}

// readRegular opens path and checks that it is still the file Lstat saw, so
// a symlink swapped in between is refused.
func readRegular(path string, seen os.FileInfo) ([]byte, error) {
	fh, err := os.Open(path) //nolint:gosec // the user names the referenced file
	if err != nil {
		return nil, err
	}

	defer func() { _ = fh.Close() }()

	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() || !os.SameFile(st, seen) {
		return nil, errNotRegular
	}

	return io.ReadAll(io.LimitReader(fh, MaxBytes+1))
}

// MaskValue returns v with every string that holds a substituted value
// replaced by the redaction mask. A value that held none is returned as is;
// otherwise a decoded JSON copy. It is for what a plan or dry run prints.
func MaskValue(v any) any {
	vals := values()
	if len(vals) == 0 || v == nil {
		return v
	}

	var raw []byte

	switch b := v.(type) {
	case []byte:
		raw = b
	case json.RawMessage:
		raw = b
	default:
		enc, err := json.Marshal(v)
		if err != nil {
			return v
		}

		raw = enc
	}

	var doc any

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	if err := dec.Decode(&doc); err != nil {
		return v
	}

	out, changed := mask(doc, vals)
	if !changed {
		return v
	}

	return out
}

// MaskJSON is MaskValue for JSON text: it returns the document re-encoded
// with the substituted values masked, or data unchanged when it held none.
func MaskJSON(data []byte) []byte {
	vals := values()
	if len(vals) == 0 {
		return data
	}

	out := MaskValue(json.RawMessage(data))
	if raw, ok := out.(json.RawMessage); ok {
		return raw
	}

	enc, err := encode(out)
	if err != nil {
		return []byte(`"` + redact.Mask + `"`)
	}

	return enc
}

func mask(v any, vals []string) (any, bool) {
	switch t := v.(type) {
	case string:
		for _, s := range vals {
			if strings.Contains(t, s) {
				return redact.Mask, true
			}
		}
	case map[string]any:
		changed := false

		for k, c := range t {
			if n, ch := mask(c, vals); ch {
				t[k], changed = n, true
			}
		}

		return t, changed
	case []any:
		changed := false

		for i, c := range t {
			if n, ch := mask(c, vals); ch {
				t[i], changed = n, true
			}
		}

		return t, changed
	}

	return v, false
}
