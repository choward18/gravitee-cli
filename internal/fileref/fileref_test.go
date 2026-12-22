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

package fileref

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/redact"
)

const secret = "s3cr3t-value-0123456789"

func writeFile(t *testing.T, dir, name, content string) string {
	t.Helper()

	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	return p
}

func reset(t *testing.T) {
	t.Helper()
	Reset()
	redact.ResetKnown()
	t.Cleanup(func() { Reset(); redact.ResetKnown() })
}

// A reference is replaced in nested objects and arrays, relative to the
// working directory or absolute, with the trailing newline removed; other
// strings, including ones that only contain the prefix, are kept.
func TestResolveNestedObjectsAndArrays(t *testing.T) {
	reset(t)

	dir := t.TempDir()
	abs := writeFile(t, dir, "secret.txt", secret+"\n")
	writeFile(t, dir, "rel.txt", "relative-value\r\n")
	t.Chdir(dir)

	doc := map[string]any{
		"resolverParameter": "@file:" + abs,
		"nested":            map[string]any{"list": []any{"keep", "@file:rel.txt", map[string]any{"deep": "@file:./rel.txt"}}},
		"other":             "see @file:rel.txt",
		"n":                 json.Number("1"),
	}

	out, err := Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}

	got, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}

	want := `{"n":1,"nested":{"list":["keep","relative-value",{"deep":"relative-value"}]},` +
		`"other":"see @file:rel.txt","resolverParameter":"` + secret + `"}`
	if string(got) != want {
		t.Fatalf("resolved %s", got)
	}

	// The value is now a known secret: every stream scrubs it.
	if got := string(redact.ScrubKnown([]byte("echo " + secret))); strings.Contains(got, secret) {
		t.Fatalf("not registered: %s", got)
	}
}

// ResolveJSON keeps a document without references byte for byte and
// re-encodes one with them, numbers kept exact.
func TestResolveJSON(t *testing.T) {
	reset(t)

	dir := t.TempDir()
	p := writeFile(t, dir, "s.txt", secret)

	plain := []byte(`{"b": 1, "a": "file: not a ref"}`)
	if got, err := ResolveJSON(plain); err != nil || string(got) != string(plain) {
		t.Fatalf("plain: %s %v", got, err)
	}

	got, err := ResolveJSON([]byte(`{"n": 12345678901234567890, "x": ["@file:` + p + `"]}`))
	if err != nil {
		t.Fatal(err)
	}

	if string(got) != `{"n":12345678901234567890,"x":["`+secret+`"]}` {
		t.Fatalf("got %s", got)
	}
}

// Every refusal is exit 7, names the JSON pointer of the field, and never
// the content of the file.
func TestResolveRefusals(t *testing.T) {
	reset(t)

	dir := t.TempDir()
	good := writeFile(t, dir, "good.txt", secret)
	big := writeFile(t, dir, "big.txt", strings.Repeat("a", MaxBytes+1)+secret)
	bad := writeFile(t, dir, "bad.txt", secret+"\xff\xfe")
	empty := writeFile(t, dir, "empty.txt", "\n")

	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}

	cases := map[string]string{
		"symlink":     link,
		"directory":   dir,
		"too large":   big,
		"not UTF-8":   bad,
		"missing":     filepath.Join(dir, "nope.txt"),
		"empty":       empty,
		"no path":     "",
		"dir in path": filepath.Join(dir, "good.txt", "x"),
	}

	for name, path := range cases {
		t.Run(name, func(t *testing.T) {
			doc := map[string]any{"a": map[string]any{"b/c": []any{"x", "@file:" + path}}}

			_, err := Resolve(doc)

			ce, ok := clierr.As(err)
			if !ok || ce.ExitCode() != 7 {
				t.Fatalf("err %v, want exit 7", err)
			}

			msg := ce.Error() + ce.Hint
			if !strings.Contains(msg, "/a/b~1c/1") {
				t.Fatalf("no pointer: %s", msg)
			}

			if strings.Contains(msg, secret) {
				t.Fatalf("content in the error: %s", msg)
			}
		})
	}
}

// MaskValue masks a substituted value wherever it sits in a body, whatever
// its length or key, and leaves a body without one untouched.
func TestMaskValue(t *testing.T) {
	reset(t)

	if got, ok := MaskValue(map[string]any{"a": "b"}).(map[string]any); !ok || got["a"] != "b" {
		t.Fatalf("no values: %v", got)
	}

	dir := t.TempDir()
	short := writeFile(t, dir, "short.txt", "ab1")

	if _, err := Resolve(map[string]any{"x": "@file:" + short}); err != nil {
		t.Fatal(err)
	}

	body := json.RawMessage(`{"config":{"resolverParameter":"ab1","list":["ab1","other"]}}`)

	b, err := json.Marshal(MaskValue(body))
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(string(b), "ab1") || strings.Count(string(b), redact.Mask) != 2 || !strings.Contains(string(b), "other") {
		t.Fatalf("masked %s", b)
	}

	if got := string(MaskJSON(body)); strings.Contains(got, "ab1") {
		t.Fatalf("MaskJSON %s", got)
	}

	untouched := []byte(`{"k":"zz"}`)
	if got := MaskJSON(untouched); string(got) != string(untouched) {
		t.Fatalf("untouched %s", got)
	}
}
