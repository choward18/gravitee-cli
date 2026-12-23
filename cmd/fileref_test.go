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

package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/factory"
	"gravitee.io/gctl/internal/fileref"
	"gravitee.io/gctl/internal/printer"
	"gravitee.io/gctl/internal/redact"
)

const fileRefSecret = "jwt-signing-secret-0123456789"

// runRedacted is runArgs through the redacting writers gctl wraps its
// streams in, with stdin.
func runRedacted(t *testing.T, stdin string, args ...string) result {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd, f := newRootCmd("test")
	off := func() bool { return false }
	f.IOStreams = factory.IOStreams{
		Out: printer.NewRedactWriter(&stdout, off), Err: printer.NewRedactWriter(&stderr, off), In: strings.NewReader(stdin),
	}
	cmd.SetOut(f.IOStreams.Out)
	cmd.SetErr(f.IOStreams.Err)

	return result{code: run(cmd, f, args), stdout: stdout.String(), stderr: stderr.String()}
}

// A body read from stdin with -f - has its @file: values replaced, in nested
// objects and arrays, before it is sent; the value never reaches stdout or
// stderr, not even through a server that echoes the body back, and the
// dry-run plan masks it.
func TestFileRefInStdinBody(t *testing.T) {
	fileref.Reset()
	redact.ResetKnown()
	t.Cleanup(func() { fileref.Reset(); redact.ResetKnown() })

	dir := t.TempDir()
	secretPath := "jwt-secret.txt"

	if err := os.WriteFile(filepath.Join(dir, secretPath), []byte(fileRefSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(dir)

	var (
		mu   sync.Mutex
		sent []byte
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method == http.MethodPost {
			mu.Lock()
			sent = body
			mu.Unlock()
		}

		_, _ = w.Write(append([]byte(`{"id":"a-1","echo":`), append(body, '}')...))
	}))
	t.Cleanup(srv.Close)

	isolate(t)
	t.Setenv("GCTL_APIM_URL", srv.URL)
	t.Setenv("GCTL_APIM_TOKEN", "synthetic-fileref-token")

	body := `{"name":"dbg","settings":{"app":{"type":"web","client_id":"cid"}},` +
		`"metadata":[{"name":"k","value":"@file:` + secretPath + `"}],"resolverParameter":"@file:` + secretPath + `"}`

	r := runRedacted(t, body, "apim", "application", "create", "-f", "-", "-o", "json")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}

	var got struct {
		Metadata          []map[string]string `json:"metadata"`
		ResolverParameter string              `json:"resolverParameter"`
	}

	mu.Lock()
	err := json.Unmarshal(sent, &got)
	mu.Unlock()

	if err != nil || got.ResolverParameter != fileRefSecret || len(got.Metadata) != 1 || got.Metadata[0]["value"] != fileRefSecret {
		t.Fatalf("sent %s (%v)", sent, err)
	}

	if strings.Contains(r.stdout+r.stderr, fileRefSecret) {
		t.Fatalf("the value was printed:\n%s\n%s", r.stdout, r.stderr)
	}

	for _, format := range []string{"json", "table"} {
		d := runRedacted(t, body, "apim", "application", "create", "-f", "-", "--dry-run", "-o", format)
		if d.code != 0 || !strings.Contains(d.stdout, redact.Mask) || strings.Contains(d.stdout+d.stderr, fileRefSecret) {
			t.Fatalf("dry run (%s): exit %d\n%s\n%s", format, d.code, d.stdout, d.stderr)
		}
	}
}

// A refused reference is exit 7 before any request; the error names the
// JSON pointer of the field and never the content.
func TestFileRefRefusedBeforeAnyCall(t *testing.T) {
	fileref.Reset()

	dir := t.TempDir()
	target := filepath.Join(dir, "real.txt")
	link := filepath.Join(dir, "link.txt")

	if err := os.WriteFile(target, []byte(fileRefSecret), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	t.Chdir(dir)
	link = "link.txt"

	srv, writes := writeRecorder(t)
	isolate(t)
	t.Setenv("GCTL_APIM_URL", srv.URL)
	t.Setenv("GCTL_APIM_TOKEN", "synthetic-fileref-token")

	r := runRedacted(t, `{"name":"dbg","list":[{"x":"@file:`+link+`"}]}`, "apim", "application", "create", "-f", "-", "-o", "json")
	if r.code != 7 || len(writes()) != 0 {
		t.Fatalf("exit %d, writes %v: %s", r.code, writes(), r.stderr)
	}

	if !strings.Contains(r.stderr, "/list/0/x") || !strings.Contains(r.stderr, "symlink") || strings.Contains(r.stderr, fileRefSecret) {
		t.Fatalf("stderr %s", r.stderr)
	}
}

// Every leaf documented as resolving @file: carries the shared sentence in
// its full help and its short help.
func TestFileRefHelp(t *testing.T) {
	root := NewRootCmd("test")
	n := 0

	for _, c := range cmdmeta.Leaves(root) {
		if c.Annotations[keyFileRefs] != "true" {
			continue
		}

		n++

		if !strings.Contains(c.Long, fileref.HelpSentence) || !strings.Contains(shortHelp(c), fileref.ShortHelp) {
			t.Fatalf("%s: no @file: sentence", cmdmeta.RelPath(c))
		}
	}

	for _, path := range []string{"apim application create", "am idp create", "ai llm-proxy create", "ai authz check"} {
		c, _, err := root.Find(strings.Fields(path))
		if err != nil || c.Annotations[keyFileRefs] != "true" {
			t.Errorf("%s is not documented", path)
		}
	}

	for _, path := range []string{"apim api export", "ai edge daemon-auth cert enrol", "deploy check"} {
		c, _, err := root.Find(strings.Fields(path))
		if err != nil || c.Annotations[keyFileRefs] == "true" {
			t.Errorf("%s is documented but takes no body", path)
		}
	}

	if n < 100 {
		t.Fatalf("only %d leaves documented", n)
	}
}
