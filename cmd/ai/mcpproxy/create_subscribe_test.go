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

package mcpproxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/internal/aicmd"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/mcpcli/mcpclitest"
	"gravitee.io/gctl/internal/redact"
)

const (
	appsP  = "/management/organizations/DEFAULT/environments/DEFAULT/applications"
	defP9  = "/management/v2/environments/DEFAULT/apis/p9"
	subsP9 = aimP + "/mcp-proxies/p9/subscriptions"
	keysP9 = v2P + "/apis/p9/subscriptions/s9/api-keys"
	// subKey is the API key the server issues: it must never be printed.
	subKey = "5b1c0e7a-canary-subscription-api-key-0001"
	// hmacKey is a shared JWT key: it must never be printed.
	hmacKey = "canary-hmac-shared-key-0123456789abcdef-0001"
	defNoRL = `{"id":"p9","name":"weather","type":"MCP_PROXY","flows":[],"flowExecution":{"mode":"DEFAULT","matchRequired":false}}`
	defRL   = `{"id":"p9","name":"weather","type":"MCP_PROXY","flows":[{"id":"f9","name":"rate-limit","enabled":true,"selectors":[],
		"request":[{"name":"Rate Limiting","enabled":true,"policy":"rate-limit","configuration":{"addHeaders":false,
		"rate":{"limit":5,"periodTime":1,"periodTimeUnit":"MINUTES","key":""}}}]}],"flowExecution":{"mode":"DEFAULT","matchRequired":false}}`
)

// subscribeServer is createServer with the application, plan, subscription,
// key and definition routes of --subscribe, --key-file and --rate-limit.
// apps is the application list a name lookup finds; security the type of
// the new plan.
func subscribeServer(apps, security string) *mcpclitest.Server {
	return createServer(true).
		On("GET", appsP+"/_paged", `{"data":[`+apps+`],"page":{"current":1,"per_page":100,"total_pages":1,"total_elements":1}}`).
		On("GET", appsP+"/a7", `{"id":"a7","name":"team","status":"ACTIVE","settings":{"app":{"client_id":"team-cid"}}}`).
		On("POST", appsP, `{"id":"a8","name":"team","status":"ACTIVE","settings":{"app":{"client_id":"team-cid"}}}`).
		On("GET", aimP+"/mcp-proxies/p9/plans", `[{"id":"pl1","name":"Default","status":"PUBLISHED","security":{"type":"`+security+`"}}]`).
		On("POST", subsP9, `{"id":"s9","status":"ACCEPTED"}`).
		On("GET", subsP9+"/s9", `{"id":"s9","status":"ACCEPTED","planId":"pl1","applicationId":"a8"}`).
		On("GET", keysP9, `{"data":[{"id":"k9","key":"`+subKey+`","createdAt":"2026-01-01T00:00:00Z","revoked":false,"expired":false}]}`).
		On("GET", defP9, defNoRL, defRL).
		On("PUT", defP9, `{}`).
		On("POST", v2P+"/apis/p9/deployments", ``)
}

var createArgs = []string{"create", "--name", "weather", "--context-path", "/weather", "--server-url", "https://mcp.example.com/mcp"}

func args(extra ...string) []string { return append(append([]string{}, createArgs...), extra...) }

// writes are the mutating calls but the path check (a POST that stores
// nothing).
func writes(s *mcpclitest.Server) []string {
	var out []string

	for _, c := range s.Mutating() {
		if !strings.Contains(c, "/_verify/") {
			out = append(out, c)
		}
	}

	return out
}

// wantCalls fails unless every call is among the mutating ones.
func wantCalls(t *testing.T, s *mcpclitest.Server, calls ...string) {
	t.Helper()

	got := strings.Join(s.Mutating(), "\n")
	for _, c := range calls {
		if !strings.Contains(got, c) {
			t.Fatalf("missing %s in\n%s", c, got)
		}
	}
}

// noSecret fails when the API key or the JWT key reached the output.
func noSecret(t *testing.T, e *mcpclitest.Env) {
	t.Helper()

	for _, s := range []string{subKey, hmacKey} {
		if strings.Contains(e.Out.String()+e.Err.String(), s) {
			t.Fatalf("a secret reached the output:\n%s\n%s", e.Out.String(), e.Err.String())
		}
	}
}

// One command creates the proxy, adds the rate limit, creates the
// application, subscribes it and writes the API key to a new 0600 file.
// --key-file makes the run dangerous: the dry run and a run without the
// token send nothing; the key is never printed.
func TestCreateSubscribesWritesTheKeyAndAddsARateLimit(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)
	t.Cleanup(redact.ResetKnown)

	out := filepath.Join(t.TempDir(), "key.txt")
	argv := args("--rate-limit", "5/m", "--subscribe", "team", "--key-file", out)

	s := subscribeServer("", "API_KEY")
	plan := mcpclitest.Plan(t, s, NewMCPProxyCmd, argv...)

	if len(writes(s)) != 0 {
		t.Fatalf("the dry run sent %v", writes(s))
	}

	var steps []string
	for _, it := range plan.Items {
		steps = append(steps, it.Action+" "+it.Path)
	}

	want := []string{"create {AIM}/mcp-proxies", "update {V2}/apis/<new>", "deploy {V2}/apis/<new>/deployments",
		"create {V1}/applications", "subscribe {AIM}/mcp-proxies/<new>/subscriptions", "reveal {V2}/apis/<new>/subscriptions/<new>/api-keys"}
	if plan.Tier != "dangerous" || strings.Join(steps, "|") != strings.Join(want, "|") ||
		!strings.Contains(notesOf(plan), "dangerous: --key-file reveals the subscription's API key") {
		t.Fatalf("plan tier %s, steps %v, notes %s", plan.Tier, steps, notesOf(plan))
	}

	s = subscribeServer("", "API_KEY")
	if code := mcpclitest.Code(s.Factory("json").Run(NewMCPProxyCmd, argv...)); code != 2 || len(writes(s)) != 0 {
		t.Fatalf("without a token: exit %d, mutating %v", code, writes(s))
	}

	token := mcpclitest.Token(t, subscribeServer("", "API_KEY"), NewMCPProxyCmd, argv...)
	s = subscribeServer("", "API_KEY")
	e := s.Factory("json")

	if err := e.Run(NewMCPProxyCmd, append(argv, "--confirm", token)...); err != nil {
		t.Fatal(err)
	}

	noSecret(t, e)

	wantCalls(t, s, "POST "+aimP+"/mcp-proxies", "PUT "+defP9, "POST "+v2P+"/apis/p9/deployments", "POST "+appsP, "POST "+subsP9)

	if fl, _ := s.Body(t, "PUT", defP9)["flows"].([]any); len(fl) != 1 || !strings.Contains(fmtAny(fl[0]), `"policy":"rate-limit"`) ||
		!strings.Contains(fmtAny(fl[0]), `"periodTimeUnit":"MINUTES"`) || !strings.Contains(fmtAny(fl[0]), `"limit":5`) {
		t.Fatalf("PUT flows %v", fl)
	}

	if b := s.Body(t, "POST", subsP9); b["applicationId"] != "a8" || b["planId"] != "pl1" {
		t.Fatalf("subscribe body %v", b)
	}

	checkSubscribed(t, mcpclitest.Action(t, e), out)
}

// checkSubscribed checks the result fields of a create with --subscribe
// and --key-file, and the key file (0600, the key).
func checkSubscribed(t *testing.T, a map[string]any, out string) {
	t.Helper()

	if a["applicationId"] != "a8" || a["applicationCreated"] != true || a["subscriptionId"] != "s9" || a["subscriptionState"] != "ACCEPTED" ||
		a["keyFile"] != out || a["keyId"] != "k9" || a["planId"] != "pl1" || a["rateLimit"] == nil {
		t.Fatalf("action %v", a)
	}

	info, err := os.Stat(out)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("key file %v %v", info, err)
	}

	if data, _ := os.ReadFile(out); strings.TrimSpace(string(data)) != subKey { //nolint:gosec // test file
		t.Fatal("the file does not hold the key")
	}
}

// --subscribe alone (no key) stays a write and reuses an application found
// by name; --key-file is declared as an escalation to dangerous.
func TestCreateSubscribeWithoutAKeyIsAWrite(t *testing.T) {
	s := subscribeServer(`{"id":"a7","name":"team"}`, "API_KEY")
	e := s.Factory("json")

	if err := e.Run(NewMCPProxyCmd, args("--subscribe", "team")...); err != nil {
		t.Fatalf("no token needed: %v", err)
	}

	if strings.Contains(strings.Join(s.Mutating(), "\n"), "POST "+appsP) {
		t.Fatalf("created an application that exists: %v", s.Mutating())
	}

	if a := mcpclitest.Action(t, e); a["applicationId"] != "a7" || a["applicationCreated"] != false || a["keyFile"] != nil {
		t.Fatalf("action %v", a)
	}

	cmd, _, err := NewMCPProxyCmd(e.F).Find([]string{"create"})
	if err != nil {
		t.Fatal(err)
	}

	if fl := cmd.Flags().Lookup("key-file"); fl == nil || fl.Annotations[cmdmeta.FlagEscalatesKey][0] != cmdmeta.TierDangerous {
		t.Fatalf("--key-file does not escalate: %v", fl)
	}
}

// Every combination the plan cannot take is exit 2 (or 5, 6) before any
// write: the key file is checked first.
func TestCreateSubscribeRefusals(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)

	dir := t.TempDir()
	existing := filepath.Join(dir, "existing")

	if err := os.WriteFile(existing, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(filepath.Join(dir, "elsewhere"), link); err != nil {
		t.Fatal(err)
	}

	jwt := []string{"--plan-security", "jwt", "--plan-config-file", writeFile(t, "jwt.json", jwtConf)}

	for name, c := range map[string]struct {
		extra []string
		apps  string
		code  int
	}{
		"key file without subscribe":  {[]string{"--key-file", filepath.Join(dir, "k")}, "", 2},
		"client id without subscribe": {[]string{"--client-id", "x"}, "", 2},
		"existing key file":           {[]string{"--subscribe", "team", "--key-file", existing}, "", 2},
		"key file is a link":          {[]string{"--subscribe", "team", "--key-file", link}, "", 2},
		"keyless plan":                {[]string{"--subscribe", "team", "--plan-security", "keyless"}, "", 2},
		"key file on a jwt plan":      {append([]string{"--subscribe", "team", "--client-id", "c", "--key-file", filepath.Join(dir, "k")}, jwt...), "", 2},
		"client id on an api key":     {[]string{"--subscribe", "team", "--client-id", "c"}, "", 2},
		"jwt plan, new app, no id":    {append([]string{"--subscribe", "team"}, jwt...), "", 2},
		"jwt plan, other client id":   {append([]string{"--subscribe", "team", "--client-id", "other"}, jwt...), `{"id":"a7","name":"team"}`, 6},
		"unknown application id":      {[]string{"--subscribe", "0b1c0e5a-0000-4000-8000-000000000009"}, "", 5},
		"bad rate limit":              {[]string{"--rate-limit", "5/d"}, "", 2},
		"zero rate limit":             {[]string{"--rate-limit", "0/m"}, "", 2},
	} {
		s := subscribeServer(c.apps, "API_KEY").On("GET", appsP+"/0b1c0e5a-0000-4000-8000-000000000009", "!404")

		code := mcpclitest.Code(s.Factory("json").Run(NewMCPProxyCmd, args(c.extra...)...))
		if code != c.code || len(writes(s)) != 0 {
			t.Errorf("%s: exit %d (want %d), mutating %v", name, code, c.code, writes(s))
		}
	}
}

// A JWT plan with an existing application that has the client_id: the
// subscription goes to the JWT plan, after the plan repair.
func TestCreateSubscribeOnAJWTPlan(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)

	s := subscribeServer(`{"id":"a7","name":"team"}`, "JWT").
		On("GET", plansP9, `{"data":[`+planDropped+`]}`).
		On("GET", planP9, planDropped, planFull).
		On("PUT", planP9, `{}`)
	e := s.Factory("json")

	if err := e.Run(NewMCPProxyCmd, args("--plan-security", "jwt", "--plan-config-file", writeFile(t, "jwt.json", jwtConf),
		"--subscribe", "team", "--client-id", "team-cid")...); err != nil {
		t.Fatal(err)
	}

	if a := mcpclitest.Action(t, e); a["applicationId"] != "a7" || a["subscriptionId"] != "s9" || a["planRepairedVia"] != "management-v2" {
		t.Fatalf("action %v", a)
	}
}

// --rate-limit alone is a write; a stored flows read-back without the flow
// is exit 6, and its hint says the proxy exists.
func TestCreateRateLimitIsAWriteAndReadsBack(t *testing.T) {
	s := subscribeServer("", "API_KEY")
	if plan := mcpclitest.Plan(t, s, NewMCPProxyCmd, args("--rate-limit", "100/h")...); plan.Tier != "write" ||
		!strings.Contains(notesOf(plan), "100 per 1 HOURS") {
		t.Fatalf("plan %+v", plan)
	}

	s = subscribeServer("", "API_KEY").On("GET", defP9, defNoRL)

	err := s.Factory("json").Run(NewMCPProxyCmd, args("--rate-limit", "100/h")...)
	if ce := clierr.Classify(err); ce.ExitCode() != 6 || !strings.Contains(ce.Hint, "the proxy p9 exists, without the rate limit") {
		t.Fatalf("read-back without the flow: %v", err)
	}
}
