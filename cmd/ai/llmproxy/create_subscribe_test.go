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

package llmproxy_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/cmd/ai/llmproxy/kit/kittest"
)

const (
	llmAppsP = kittest.V1Env + "/applications"
	llmSubsP = pxy + "/subscriptions"
	llmKey   = "9e4d1c2b-canary-llm-subscription-key-0001"
)

// subscribeFake is createFake with the application, plan, subscription and
// key routes of --subscribe and --key-file.
func subscribeFake(apps string) *kittest.Fake {
	return createFake().
		On("GET", llmAppsP+"/_paged", 200, `{"data":[`+apps+`],"page":{"current":1,"per_page":100,"total_pages":1,"total_elements":1}}`).
		On("GET", llmAppsP+"/a7", 200, `{"id":"a7","name":"team-app","status":"ACTIVE"}`).
		On("POST", llmAppsP, 201, `{"id":"a8","name":"team-app","status":"ACTIVE"}`).
		On("GET", pxy+"/plans", 200, `[{"id":"pl1","name":"team-api-key","status":"PUBLISHED","security":{"type":"API_KEY"}}]`).
		On("POST", llmSubsP, 201, `{"id":"s9","status":"ACCEPTED"}`).
		On("GET", llmSubsP+"/s9", 200, `{"id":"s9","status":"ACCEPTED","planId":"pl1","applicationId":"a8"}`).
		On("GET", kittest.V2+"/apis/"+id+"/subscriptions/s9/api-keys", 200,
			`{"data":[{"id":"k9","key":"`+llmKey+`","createdAt":"2026-01-01T00:00:00Z","revoked":false,"expired":false}]}`)
}

// --subscribe with --key-file: dangerous (nothing sent without the token),
// then the proxy, the application, the subscription and a 0600 key file in
// one run; the key is never printed.
func TestCreateSubscribesAndWritesTheKey(t *testing.T) {
	out := filepath.Join(t.TempDir(), "key.txt")
	args := []string{"llm-proxy", "create", "--name", "team", "--target", "https://llm.example.com/v1", "--model", "m1",
		"--subscribe", "team-app", "--key-file", out}

	fk := subscribeFake("")

	tier, methods, notes := kittest.Run(t, fk, append(args, "--dry-run")...).WantCode(t, 0).Plan(t)
	if tier != "dangerous" || strings.Join(methods, ",") != "POST,POST,POST,POST,POST,GET" ||
		!strings.Contains(strings.Join(notes, "|"), "dangerous: --key-file reveals") {
		t.Fatalf("plan %s %v %v", tier, methods, notes)
	}

	for _, c := range fk.Mutations() {
		if !strings.Contains(c.Path, "/_verify/") {
			t.Fatalf("the dry run sent %s", c)
		}
	}

	fk.Reset()
	kittest.Run(t, fk, args...).WantCode(t, 2)

	for _, c := range fk.Mutations() {
		if !strings.Contains(c.Path, "/_verify/") {
			t.Fatalf("without a token: %s", c)
		}
	}

	fk.Reset()

	_, r := kittest.Confirmed(t, fk, args...)
	r.WantCode(t, 0)

	if strings.Contains(r.Stdout+r.Stderr, llmKey) {
		t.Fatalf("the key reached the output:\n%s\n%s", r.Stdout, r.Stderr)
	}

	res := r.JSON(t)
	if res["applicationId"] != "a8" || res["subscriptionId"] != "s9" || res["keyFile"] != out || res["status"] != "created" {
		t.Fatalf("result %v", res)
	}

	if b := kittest.Obj(kittest.LastBody(t, fk, "POST", llmSubsP)); b["applicationId"] != "a8" || b["planId"] != "pl1" {
		t.Fatalf("subscribe body %v", b)
	}

	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", info, err)
	}

	if data, _ := os.ReadFile(out); strings.TrimSpace(string(data)) != llmKey { //nolint:gosec // test file
		t.Fatal("the file does not hold the key")
	}
}

// --subscribe alone is a write (an existing application by name); the
// flags that need --subscribe, or an API key plan, are exit 2 before any
// write.
func TestCreateSubscribeIsAWriteAndRefusals(t *testing.T) {
	base := []string{"llm-proxy", "create", "--name", "team", "--target", "https://llm.example.com/v1", "--model", "m1"}

	fk := subscribeFake(`{"id":"a7","name":"team-app"}`)
	if tier, _, _ := kittest.Run(t, fk, append(base, "--subscribe", "team-app", "--dry-run")...).WantCode(t, 0).Plan(t); tier != "write" {
		t.Fatalf("tier %s", tier)
	}

	r := kittest.Run(t, fk, append(base, "--subscribe", "team-app")...).WantCode(t, 0).JSON(t)
	if r["applicationId"] != "a7" || r["applicationCreated"] != false {
		t.Fatalf("result %v", r)
	}

	existing := filepath.Join(t.TempDir(), "existing")
	_ = os.WriteFile(existing, []byte("x"), 0o600)

	for name, extra := range map[string][]string{
		"key file without subscribe": {"--key-file", filepath.Join(t.TempDir(), "k")},
		"existing key file":          {"--subscribe", "team-app", "--key-file", existing},
		"keyless plan":               {"--subscribe", "team-app", "--plan", "keyless"},
		"client id on an api key":    {"--subscribe", "team-app", "--client-id", "c"},
	} {
		fk := subscribeFake("")
		kittest.Run(t, fk, append(base, extra...)...).WantCode(t, 2)

		for _, c := range fk.Mutations() {
			if !strings.Contains(c.Path, "/_verify/") {
				t.Errorf("%s: sent %s", name, c)
			}
		}
	}
}
