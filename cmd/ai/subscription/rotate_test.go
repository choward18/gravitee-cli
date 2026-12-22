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

package subscription_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/internal/aiop/aioptest"
)

// rotate issues a new key, revokes the active one and writes the new key
// to a new 0600 file: dangerous (nothing sent without the token), the
// plan lists every request, and no key reaches stdout or stderr.
func TestKeyRotateRenewsRevokesAndWritesTheNewKey(t *testing.T) {
	out := filepath.Join(t.TempDir(), "new-key.txt")
	st := newStore("ACCEPTED")
	argv := []string{"subscription", "key", "rotate", "--api", api, "s1", "-f", out}

	srv := st.server()
	r := aioptest.Run(t, srv, append(argv, "--dry-run", "-o", "json")...)

	if r.Err != nil || len(srv.Mutating()) != 0 {
		t.Fatalf("dry run: %v, mutating %v", r.Err, srv.Mutating())
	}

	plan := aioptest.DecodeJSON(t, r)
	if actions := planActions(plan); plan["tier"] != "dangerous" || len(actions) != 3 || !strings.Contains(actions[0], "renew ") ||
		!strings.HasSuffix(actions[1], "/api-keys/k1/_revoke") || !strings.HasPrefix(actions[2], "reveal ") {
		t.Fatalf("plan tier %v, items %v", plan["tier"], actions)
	}

	srv = st.server()
	if r = aioptest.Run(t, srv, append(argv, "-o", "json")...); r.Code != 2 || len(srv.Mutating()) != 0 {
		t.Fatalf("without a token: exit %d, mutating %v", r.Code, srv.Mutating())
	}

	if _, err := os.Stat(out); err == nil {
		t.Fatal("a file was written before confirmation")
	}

	srv = st.server()
	r = aioptest.Run(t, srv, append(argv, "--confirm", aioptest.Token(t, r), "-o", "json")...)

	if r.Err != nil {
		t.Fatal(r.Err)
	}

	noKey(t, r)

	if got := strings.Join(srv.Mutating(), "\n"); !strings.Contains(got, "_renew") || !strings.Contains(got, "k1/_revoke") {
		t.Fatalf("mutating %s", got)
	}

	res := aioptest.DecodeJSON(t, r)
	if res["id"] != "k2" || res["status"] != "rotated" || res["path"] != out || aioptestLen(res["revokedKeys"]) != 1 {
		t.Fatalf("result %v", res)
	}

	checkRotated(t, st, out)
}

// checkRotated checks the new key file (0600, the new key) and that the
// old key is revoked.
func checkRotated(t *testing.T, st *subStore, out string) {
	t.Helper()

	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", info, err)
	}

	if data, _ := os.ReadFile(out); strings.TrimSpace(string(data)) != keyVal2 { //nolint:gosec // test file
		t.Fatal("the file does not hold the new key")
	}

	for _, k := range st.keys {
		if k["id"] == "k1" && k["revoked"] != true {
			t.Fatal("the old key is still active")
		}
	}
}

// planActions are "action path" of every item of a printed plan.
func planActions(plan map[string]any) []string {
	items, _ := plan["items"].([]any)
	actions := make([]string, 0, len(items))

	for _, it := range items {
		m, _ := it.(map[string]any)
		action, _ := m["action"].(string)
		path, _ := m["path"].(string)
		actions = append(actions, action+" "+path)
	}

	return actions
}

// The file is checked before any call: an existing path or a symbolic
// link is exit 2 with zero calls. A subscription that cannot get a new
// key is exit 6 with nothing sent.
func TestKeyRotateRefusals(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")

	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "target"), link); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"existing": {"-f", existing}, "link": {"-f", link}, "no file": {}, "two ids": {"s2", "-f", filepath.Join(dir, "k")},
	} {
		srv := newStore("ACCEPTED").server()
		argv := append([]string{"subscription", "key", "rotate", "--api", api, "s1"}, args...)

		if r := aioptest.Run(t, srv, append(argv, "--dry-run")...); r.Code != 2 || len(srv.Calls()) != 0 {
			t.Errorf("%s: exit %d, calls %v", name, r.Code, srv.Calls())
		}
	}

	srv := newStore("PENDING").server()
	r := aioptest.Run(t, srv, "subscription", "key", "rotate", "--api", api, "s1", "-f", filepath.Join(dir, "k"), "--dry-run")

	if r.Code != 6 || len(srv.Mutating()) != 0 {
		t.Fatalf("pending: exit %d, mutating %v", r.Code, srv.Mutating())
	}
}

func aioptestLen(v any) int {
	l, _ := v.([]any)

	return len(l)
}
