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
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestMain runs the package as a person's shell would: the help tests do
// not depend on the agent the tests happen to run under.
func TestMain(m *testing.M) {
	_ = os.Unsetenv("CLAUDECODE")
	_ = os.Unsetenv(EnvHelp)

	os.Exit(m.Run())
}

// An agent gets the short help: the summary, the write contract, the
// command's own flags and two examples, at most half the full text; help
// --full and GCTL_HELP=full give the full text back, and a person's help is
// unchanged.
func TestAgentHelpIsShort(t *testing.T) {
	isolate(t)

	args := []string{"ai", "mcp-proxy", "create", "--help"}
	full := runArgs(t, false, args...)

	t.Setenv("CLAUDECODE", "1")

	short := runArgs(t, false, args...)
	if short.code != 0 || len(short.stdout)*2 > len(full.stdout) {
		t.Fatalf("short help is %d bytes, full %d (exit %d)", len(short.stdout), len(full.stdout), short.code)
	}

	for _, want := range []string{"Usage: gctl ai mcp-proxy create", "--confirm <token>", "--server-url", "Full help: gctl help --full ai mcp-proxy create"} {
		if !strings.Contains(short.stdout, want) {
			t.Errorf("short help lacks %q:\n%s", want, short.stdout)
		}
	}

	if strings.Contains(short.stdout, "Global Flags:") {
		t.Errorf("short help describes the global flags")
	}

	if again := runArgs(t, false, "help", "--full", "ai", "mcp-proxy", "create"); again.stdout != full.stdout {
		t.Errorf("help --full differs from the full help")
	}

	t.Setenv(EnvHelp, "full")

	if again := runArgs(t, false, args...); again.stdout != full.stdout {
		t.Errorf("GCTL_HELP=full differs from the full help")
	}
}

// apim and am keep their own help (the context header) for a person and
// get the short form for an agent, which names the intercepted --dry-run.
func TestAgentHelpAPIMAndGroups(t *testing.T) {
	isolate(t)
	t.Setenv("GCTL_AGENT", "test")

	r := runArgs(t, false, "apim", "api-key", "revoke", "--help")
	if !strings.Contains(r.stdout, "Tier dangerous: --dry-run prints the first request") {
		t.Fatalf("apim short help:\n%s", r.stdout)
	}

	r = runArgs(t, true, "ai", "mcp-proxy", "--help")
	if !strings.Contains(r.stdout, "Commands:") || !strings.Contains(r.stdout, "list [read]") {
		t.Fatalf("group short help:\n%s", r.stdout)
	}
}

// Keywords find a command by what it does, best match first.
func TestCommandsKeywordSearch(t *testing.T) {
	isolate(t)

	for q, want := range map[string]string{
		"rate limit mcp":          "ai mcp-proxy set",
		"api key revoke":          "apim api-key revoke",
		"subscription key reveal": "ai subscription key reveal",
	} {
		r := runArgs(t, false, append([]string{"commands", "--brief", "--json"}, strings.Fields(q)...)...)
		if r.code != 0 || !strings.HasPrefix(strings.TrimSpace(r.stdout), "[\n  {\n    \"args\"") {
			t.Fatalf("%q: exit %d\n%s", q, r.code, r.stdout)
		}

		if !strings.Contains(strings.SplitN(r.stdout, "}", 2)[0], `"path": "`+want+`"`) {
			t.Errorf("%q: first match is not %s:\n%s", q, want, r.stdout)
		}
	}
}

// A search shows how to call each match, so no --help is needed after it:
// the usage line and the required flags in text, usage and required in
// --brief --json. The listing without keywords keeps its table.
func TestCommandsSearchShowsUsage(t *testing.T) {
	isolate(t)

	r := runArgs(t, false, "commands", "--limit", "1", "subscription", "create", "apim")
	if r.code != 0 {
		t.Fatalf("exit %d: %s", r.code, r.stderr)
	}

	for _, want := range []string{
		"apim subscription create  [write, gctl-ro: no]",
		"  Usage: apim subscription create --api <apiId> --plan <planId> --app <appId> [flags]",
		"  Required: --api <string> --app <string> --plan <string>",
	} {
		if !strings.Contains(r.stdout, want) {
			t.Errorf("text search lacks %q:\n%s", want, r.stdout)
		}
	}

	if strings.Contains(r.stdout, "gctl apim") {
		t.Errorf("the usage line keeps the binary name:\n%s", r.stdout)
	}

	r = runArgs(t, false, "commands", "--brief", "--json", "--limit", "1", "subscription", "create", "apim")

	var brief []struct {
		Path     string   `json:"path"`
		Usage    string   `json:"usage"`
		Required []string `json:"required"`
	}

	if err := json.Unmarshal([]byte(r.stdout), &brief); err != nil || len(brief) != 1 {
		t.Fatalf("brief: %v\n%s", err, r.stdout)
	}

	if b := brief[0]; b.Path != "apim subscription create" || b.Usage != "apim subscription create --api <apiId> --plan <planId> --app <appId> [flags]" ||
		strings.Join(b.Required, ",") != "api,app,plan" {
		t.Fatalf("brief = %+v", b)
	}

	// A match without required flags has an empty list, never null.
	r = runArgs(t, false, "commands", "--brief", "--json", "--limit", "1", "apim", "api", "audit")
	if !strings.Contains(r.stdout, `"required": []`) || !strings.Contains(r.stdout, `"usage": "apim api audit`) {
		t.Fatalf("brief audit:\n%s", r.stdout)
	}

	// A flag the command checks itself and documents as required counts.
	r = runArgs(t, false, "commands", "--brief", "--json", "--limit", "1", "ai", "subscription", "key", "reveal")
	if !strings.Contains(r.stdout, `"required": [
      "api"
    ]`) {
		t.Fatalf("brief key reveal:\n%s", r.stdout)
	}

	// gctl-ro strips its own name.
	r = runArgs(t, true, "commands", "--limit", "1", "apim", "api", "audit")
	if !strings.Contains(r.stdout, "  Usage: apim api audit <apiId> [flags]") {
		t.Fatalf("gctl-ro search:\n%s", r.stdout)
	}

	// Without keywords: the table, unchanged.
	r = runArgs(t, false, "commands", "--prefix", "apim api")
	if !strings.HasPrefix(r.stdout, "PATH") || strings.Contains(r.stdout, "Usage:") {
		t.Fatalf("table:\n%s", r.stdout)
	}
}
