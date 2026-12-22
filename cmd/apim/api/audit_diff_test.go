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

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"gravitee.io/gctl/internal/client"
	"gravitee.io/gctl/internal/testutil"
)

// auditEntries are three entries as 4.14.3 records them (newest first): a
// subscription closed (add + replace), an endpoint credential changed (a
// secret path, and a nested secret key), and one whose patch is not JSON.
var auditEntries = []string{
	`{"id":"au-3","event":"SUBSCRIPTION_CLOSED","createdAt":"2026-12-22T22:03:01.565Z",` +
		`"user":{"id":"u-1","displayName":"admin"},` +
		`"patch":"[{\"op\":\"add\",\"path\":\"/closedAt\",\"value\":1797976981.565},{\"op\":\"replace\",\"path\":\"/status\",\"value\":\"CLOSED\"}]"}`,
	`{"id":"au-2","event":"API_UPDATED","createdAt":1797976603000,"user":{"id":"u-2"},` +
		`"patch":"[{\"op\":\"replace\",\"path\":\"/endpointGroups/0/endpoints/0/configuration/password\",\"value\":\"CANARY-path-secret\"},` +
		`{\"op\":\"add\",\"path\":\"/endpointGroups/0/sharedConfiguration\",\"value\":{\"headers\":[{\"name\":\"Authorization\",\"value\":\"Bearer CANARY-header\"}]}},` +
		`{\"op\":\"remove\",\"path\":\"/description\"},{\"op\":\"copy\",\"from\":\"/name\",\"path\":\"/crossId\"}]"}`,
	`{"id":"au-1","event":"API_CREATED","createdAt":"2026-12-22T21:00:00Z","user":{"id":"u-1","displayName":"admin"},` +
		`"patch":"not json CANARY-raw"}`,
}

// auditServer is an httptest fake of GET {V2}/apis/api-1/audits: it pages
// auditEntries by page and perPage and records every query.
func auditServer(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()

	var (
		mu      sync.Mutex
		queries []string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || !strings.HasSuffix(r.URL.Path, "/apis/api-1/audits") {
			http.NotFound(w, r)

			return
		}

		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()

		n := len(auditEntries)
		if pp := r.URL.Query().Get("perPage"); pp == "1" {
			n = 1
		}

		_, _ = w.Write([]byte(`{"data":[` + strings.Join(auditEntries[:n], ",") + `],` +
			`"pagination":{"page":1,"perPage":10,"pageCount":1,"totalCount":3,"pageItemsCount":` + string(rune('0'+n)) + `}}`))
	}))
	t.Cleanup(srv.Close)

	return srv, func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string{}, queries...)
	}
}

func auditTC(t *testing.T, srv *httptest.Server, format string) *testutil.TestContext {
	t.Helper()

	tc := testutil.NewFactory(client.NewHTTPClient(client.HTTPClientConfig{BaseURL: srv.URL, Token: "tok"}))
	tc.Factory.OutputFormat = format

	return tc
}

// --diff prints each entry's time, user (display name, else id), event and
// changes as "path: old → new", with the old value "not recorded"; secrets
// stay masked by path and by key, and an unreadable patch is named, not
// printed.
func TestAuditDiffText(t *testing.T) {
	srv, queries := auditServer(t)
	tc := auditTC(t, srv, "table")

	if err := testutil.Execute(newAuditCmd(tc.Factory), "api-1", "--diff"); err != nil {
		t.Fatal(err)
	}

	out := tc.Out.String()
	for _, want := range []string{
		"2026-12-22T22:03:01.565Z  SUBSCRIPTION_CLOSED  by admin  (au-3)",
		"  /closedAt: (added) → 1797976981.565",
		`  /status: (old value not recorded) → "CLOSED"`,
		"API_UPDATED  by u-2  (au-2)",
		`  /endpointGroups/0/endpoints/0/configuration/password: (old value not recorded) → "********"`,
		"  /description: (old value not recorded) → removed",
		"  /crossId: (old value not recorded) → copy of /name",
		"API_CREATED  by admin  (au-1)\n  (the patch cannot be read: it is masked whole)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}

	if strings.Contains(out, "CANARY") {
		t.Fatalf("a secret was printed:\n%s", out)
	}

	if q := queries(); len(q) != 1 || q[0] != "page=1&perPage=10" {
		t.Fatalf("queries %v", q)
	}
}

// --last N reads the first page of N entries; with -o json the diff
// carries the same structure (time, user, event, changes[] with op, path,
// value and old null / oldRecorded false).
func TestAuditLastDiffJSON(t *testing.T) {
	srv, queries := auditServer(t)
	tc := auditTC(t, srv, "json")

	if err := testutil.Execute(newAuditCmd(tc.Factory), "api-1", "--last", "1", "--diff"); err != nil {
		t.Fatal(err)
	}

	var doc struct {
		Data []struct {
			Time    string `json:"time"`
			User    string `json:"user"`
			Event   string `json:"event"`
			Changes []struct {
				Old         any    `json:"old"`
				Value       any    `json:"value"`
				Op          string `json:"op"`
				Path        string `json:"path"`
				OldRecorded bool   `json:"oldRecorded"`
			} `json:"changes"`
		} `json:"data"`
	}

	if err := json.Unmarshal(tc.Out.Bytes(), &doc); err != nil {
		t.Fatalf("%v\n%s", err, tc.Out.String())
	}

	if len(doc.Data) != 1 {
		t.Fatalf("data = %+v", doc.Data)
	}

	e := doc.Data[0]
	if e.Time != "2026-12-22T22:03:01.565Z" || e.User != "admin" || e.Event != "SUBSCRIPTION_CLOSED" || len(e.Changes) != 2 {
		t.Fatalf("entry = %+v", e)
	}

	if c := e.Changes[1]; c.Op != "replace" || c.Path != "/status" || c.Value != "CLOSED" || c.Old != nil || c.OldRecorded {
		t.Fatalf("change = %+v", c)
	}

	if q := queries(); len(q) != 1 || q[0] != "page=1&perPage=1" {
		t.Fatalf("queries %v", q)
	}

	// The JSON diff of every entry keeps the secrets masked.
	tc = auditTC(t, srv, "json")
	if err := testutil.Execute(newAuditCmd(tc.Factory), "api-1", "--diff"); err != nil || strings.Contains(tc.Out.String(), "CANARY") {
		t.Fatalf("json diff: %v\n%s", err, tc.Out.String())
	}

	// --last without --diff keeps the listing.
	tc = auditTC(t, srv, "table")
	if err := testutil.Execute(newAuditCmd(tc.Factory), "api-1", "--last", "1"); err != nil || !strings.HasPrefix(tc.Out.String(), "ID") {
		t.Fatalf("--last listing: %v\n%s", err, tc.Out.String())
	}
}

// --last outside 1..100, or with --page, --per-page, --all or --types, is
// a usage error before any call.
func TestAuditLastRefusals(t *testing.T) {
	srv, queries := auditServer(t)

	for _, args := range [][]string{
		{"--last", "0"}, {"--last", "101"}, {"--last", "2", "--all"}, {"--last", "2", "--page", "2"},
		{"--last", "2", "--per-page", "5"}, {"--last", "2", "--types"}, {"--diff", "--types"},
	} {
		tc := auditTC(t, srv, "json")
		if err := testutil.Execute(newAuditCmd(tc.Factory), append([]string{"api-1"}, args...)...); exitCode(err) != 2 {
			t.Errorf("%v: exit %d", args, exitCode(err))
		}
	}

	if q := queries(); len(q) != 0 {
		t.Fatalf("calls %v", q)
	}
}
