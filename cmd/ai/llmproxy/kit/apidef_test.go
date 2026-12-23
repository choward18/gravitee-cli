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

package kit_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"gravitee.io/gctl/cmd/ai/llmproxy/kit"
	"gravitee.io/gctl/internal/apim"
	"gravitee.io/gctl/internal/client"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/factory"
)

const storedDef = `{"id":"a1","name":"n","flows":[{"id":"f1","name":"pep","enabled":true,"selectors":[],
	"request":[{"name":"s","enabled":true,"policy":"authz-pep","configuration":{"denyStatus":403}}],"response":[]}],
	"flowExecution":{"mode":"DEFAULT","matchRequired":false},"analytics":{"enabled":true}}`

func TestNormalizeV4FlowsShapes(t *testing.T) {
	for name, in := range map[string]string{
		"list":        `[{"name":"a","request":[{"policy":"p"}]}]`,
		"get shape":   `{"flows":[{"name":"a","request":[{"policy":"p"}]}]}`,
		"llm shape":   `{"commonFlows":[{"name":"a","request":[{"policy":"p"}]}]}`,
		"explicit on": `{"flows":[{"name":"a","enabled":true,"request":[{"policy":"p","enabled":true}]}]}`,
	} {
		got, err := kit.NormalizeV4Flows(decode(t, in))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}

		want := decode(t, `{"flows":[{"name":"a","enabled":true,"request":[{"policy":"p","enabled":true}]}],"flowExecution":null}`)
		if !kit.Equal(got, want) {
			t.Fatalf("%s: %s", name, kit.Canonical(got))
		}
	}

	for name, in := range map[string]string{
		"plans":     `{"flows":[],"plans":[]}`,
		"scalar":    `"x"`,
		"not list":  `{"flows":{}}`,
		"bad flow":  `{"flows":["x"]}`,
		"no object": `7`,
	} {
		if _, err := kit.NormalizeV4Flows(decode(t, in)); clierr.Classify(err).ExitCode() != 2 {
			t.Fatalf("%s: %v, want exit 2", name, err)
		}
	}

	if got, _ := kit.NormalizeV4Flows(decode(t, `{}`)); !kit.Equal(got, decode(t, `{"flows":[],"flowExecution":null}`)) {
		t.Fatalf("empty: %s", kit.Canonical(got))
	}
}

func TestEscalateV4Flows(t *testing.T) {
	before, _ := kit.ProjectV4Flows(decode(t, storedDef))

	same, _ := kit.NormalizeV4Flows(decode(t, `{"flows":[{"name":"pep","selectors":[],"request":[{"policy":"authz-pep","configuration":{"denyStatus":403}}]},{"name":"new"}]}`))
	if r := kit.EscalateV4Flows(before, kit.CompleteV4Flows(before, same)); len(r) != 0 {
		t.Fatalf("adding a flow escalated: %v", r)
	}

	removed, _ := kit.NormalizeV4Flows(decode(t, `{"flows":[]}`))
	if r := kit.EscalateV4Flows(before, removed); len(r) != 1 || !strings.Contains(r[0], `"authz-pep"`) {
		t.Fatalf("removing the PEP: %v", r)
	}

	mode, _ := kit.NormalizeV4Flows(decode(t, `{"flows":[],"flowExecution":{"mode":"BEST_MATCH"}}`))
	if r := kit.EscalateV4Flows(before, mode); len(r) != 2 || !strings.Contains(strings.Join(r, ";"), "execution mode") {
		t.Fatalf("mode change: %v", r)
	}

	if _, err := kit.ProjectV4Flows(decode(t, `[]`)); err == nil {
		t.Fatal("a list is not a definition")
	}

	if p, _ := kit.ProjectV4Flows(decode(t, `{}`)); !kit.Equal(p, decode(t, `{"flows":[],"flowExecution":null}`)) {
		t.Fatalf("no flows: %s", kit.Canonical(p))
	}
}

// Adding, enabling or changing a policy step of an MCP or A2A proxy's
// flows is dangerous; a step that can send request data to another host,
// run a script or set identity says why. A disabled new step, a step kept
// as stored, or a new step of a policy that only limits traffic
// (rate-limit, quota, spike-arrest) is not.
func TestEscalateV4FlowsAddedSteps(t *testing.T) {
	const pep = `{"name":"pep","selectors":[],"request":[{"policy":"authz-pep","configuration":{"denyStatus":403}}]}`

	before, _ := kit.ProjectV4Flows(decode(t, storedDef))

	for step, want := range map[string]string{
		`{"policy":"http-callout","configuration":{"url":"https://elsewhere.example"}}`:                        "another host",
		`{"policy":"dynamic-routing","configuration":{}}`:                                                      "another host",
		`{"policy":"groovy","configuration":{"onRequestScript":"x"}}`:                                          "script",
		`{"policy":"javascript","configuration":{}}`:                                                           "script",
		`{"policy":"policy-assign-attributes","configuration":{}}`:                                             "identity",
		`{"policy":"transform-headers","configuration":{"addHeaders":[{"name":"Authorization","value":"x"}]}}`: "Authorization",
		`{"policy":"transform-headers","configuration":{"addHeaders":[{"name":"X-Trace","value":"x"}]}}`:       "every matching call",
		`{"policy":"json-validation","configuration":{}}`:                                                      "every matching call",
		`{"policy":"authz-pep","configuration":{}}`:                                                            "every matching call",
		`{"policy":"rate-limit","configuration":{}}`:                                                           "",
		`{"policy":"quota","configuration":{}}`:                                                                "",
		`{"policy":"spike-arrest","configuration":{}}`:                                                         "",
		`{"policy":"http-callout","enabled":false,"configuration":{}}`:                                         "",
	} {
		after, _ := kit.NormalizeV4Flows(decode(t, `{"flows":[`+pep+`,{"name":"new","request":[`+step+`]}]}`))

		r := kit.EscalateV4Flows(before, kit.CompleteV4Flows(before, after))
		if want == "" {
			if len(r) != 0 {
				t.Errorf("%s: a disabled or limiting new step escalated: %v", step, r)
			}

			continue
		}

		if len(r) != 1 || !strings.Contains(r[0], "added, enabled or changed") || !strings.Contains(r[0], want) {
			t.Errorf("%s: reasons %v, want one naming %q", step, r, want)
		}
	}

	// A step already stored is not added again; enabling it or changing
	// its configuration is.
	stored := `{"flows":[` + pep + `,{"name":"rl","request":[{"policy":"%s","enabled":%s,"configuration":%s}]}]}`
	flows := func(policy, enabled, conf string) any {
		v, _ := kit.NormalizeV4Flows(decode(t, fmt.Sprintf(stored, policy, enabled, conf)))

		return v
	}

	off, on := flows("transform-headers", "false", `{"scope":"REQUEST"}`), flows("transform-headers", "true", `{"scope":"REQUEST"}`)
	changed := flows("transform-headers", "true", `{"scope":"RESPONSE"}`)

	if r := kit.EscalateV4Flows(on, on); len(r) != 0 {
		t.Fatalf("unchanged step: %v", r)
	}

	if r := kit.EscalateV4Flows(off, on); len(r) != 1 || !strings.Contains(r[0], `"transform-headers" in rl/request is added, enabled or changed`) {
		t.Fatalf("enabling a step: %v", r)
	}

	if r := kit.EscalateV4Flows(on, changed); len(r) != 2 || !strings.Contains(strings.Join(r, "|"), "is added, enabled or changed") {
		t.Fatalf("changing a step: %v", r)
	}
}

// A step of a policy that only limits traffic (rate-limit, quota,
// spike-arrest) is a write to add, enable or change; removing or disabling
// it, or moving it to another flow with other selectors or condition, stays
// dangerous.
func TestEscalateV4FlowsLimitSteps(t *testing.T) {
	const pep = `{"name":"pep","selectors":[],"request":[{"policy":"authz-pep","configuration":{"denyStatus":403}}]}`

	flows := func(rest string) any {
		v, _ := kit.NormalizeV4Flows(decode(t, `{"flows":[`+pep+rest+`]}`))

		return v
	}

	for _, policy := range []string{"rate-limit", "quota", "spike-arrest"} {
		step := func(enabled, conf string) string {
			return `,{"name":"rl","request":[{"policy":"` + policy + `","enabled":` + enabled + `,"configuration":` + conf + `}]}`
		}

		none, on, off := flows(""), flows(step("true", `{"limit":5}`)), flows(step("false", `{"limit":5}`))
		changed := flows(step("true", `{"limit":1000}`))
		moved := flows(`,{"name":"other","condition":"{#request.headers['x'] != null}","request":[{"policy":"` + policy + `","configuration":{"limit":5}}]}`)

		for name, c := range map[string]struct {
			before, after any
			want          string
		}{
			"added":    {none, on, ""},
			"enabled":  {off, on, ""},
			"changed":  {on, changed, "is removed, disabled or changed"},
			"removed":  {on, none, "is removed, disabled or changed"},
			"disabled": {on, off, "is removed, disabled or changed"},
			"moved":    {on, moved, "is removed, disabled or changed"},
		} {
			r := kit.EscalateV4Flows(c.before, kit.CompleteV4Flows(c.before, c.after))

			switch {
			case c.want == "" && len(r) != 0:
				t.Errorf("%s %s: escalated %v", policy, name, r)
			case c.want != "" && (len(r) != 1 || !strings.Contains(r[0], c.want) || !strings.Contains(r[0], policy)):
				t.Errorf("%s %s: reasons %v, want one naming %q", policy, name, r, c.want)
			}
		}
	}

	// A limit step next to a script in the same change: the script still
	// makes it dangerous, and only the script is named.
	before := flows("")
	after := flows(`,{"name":"rl","request":[{"policy":"rate-limit","configuration":{"limit":5}},` +
		`{"policy":"groovy","configuration":{"script":"x"}}]}`)

	if r := kit.EscalateV4Flows(before, kit.CompleteV4Flows(before, after)); len(r) != 1 || !strings.Contains(r[0], `"groovy"`) {
		t.Fatalf("rate-limit with a script: %v", r)
	}

	// Changing a limit step's policy to another one is a removal.
	rl := flows(`,{"name":"rl","request":[{"policy":"rate-limit","configuration":{"limit":5}}]}`)
	callout := flows(`,{"name":"rl","request":[{"policy":"http-callout","configuration":{"url":"https://x.example.com"}}]}`)

	if r := kit.EscalateV4Flows(rl, callout); len(r) != 2 {
		t.Fatalf("rate-limit replaced by a callout: %v", r)
	}
}

// The LLM proxy flows section keeps the narrower rule: only a risky new
// step escalates.
func TestFlowStepReasonsAddedRiskyOnly(t *testing.T) {
	before := decode(t, `[]`)

	if r := kit.FlowStepReasons(before, decode(t, `[{"name":"f","request":[{"policy":"rate-limit"}]}]`)); len(r) != 0 {
		t.Fatalf("rate-limit escalated: %v", r)
	}

	if r := kit.FlowStepReasons(before, decode(t, `[{"name":"f","request":[{"policy":"groovy"}]}]`)); len(r) != 1 {
		t.Fatalf("groovy: %v", r)
	}
}

func TestEscalateAnalytics(t *testing.T) {
	on := decode(t, `{"enabled":true,"logging":{"content":{"headers":false}}}`)

	if r := kit.EscalateAnalytics(on, decode(t, `{"enabled":false}`)); len(r) != 1 || !strings.Contains(r[0], "turned off") {
		t.Fatalf("off: %v", r)
	}

	if r := kit.EscalateAnalytics(on, decode(t, `{"enabled":true,"logging":{"content":{"headers":true,"payload":true}}}`)); len(r) != 2 {
		t.Fatalf("content: %v", r)
	}

	if r := kit.EscalateAnalytics(decode(t, `{"enabled":true,"logging":{"content":{"payload":true}}}`),
		decode(t, `{"enabled":true,"logging":{"content":{"payload":true}}}`)); len(r) != 0 {
		t.Fatalf("kept: %v", r)
	}
}

// apiDefFactory serves the definition from an APIM mock and records the PUT.
func apiDefFactory(def string, putErr error, put *[]byte) *factory.Factory {
	f := &factory.Factory{}
	f.SetAPIMService(&apim.MockService{
		GetAPIWithETagFunc: func(string) (json.RawMessage, string, error) { return json.RawMessage(def), `"e1"`, nil },
		UpdateAPIIfMatchFunc: func(_ string, b json.RawMessage, etag string) (json.RawMessage, error) {
			if etag != `"e1"` {
				return nil, errors.New("no If-Match")
			}

			*put = b

			return b, putErr
		},
	})

	return f
}

func TestAPIDefSectionWritesTheDefinitionBackWithIfMatch(t *testing.T) {
	var put []byte

	f := apiDefFactory(storedDef, nil, &put)

	sec, err := kit.APIDefSection(f, "a1", "flows")
	if err != nil {
		t.Fatal(err)
	}

	if _, err = sec.Write(map[string]any{"flows": []any{}}); err == nil {
		t.Fatal("a write before the read must fail")
	}

	got, err := kit.APIDefRead(f, "a1", "analytics")
	if err != nil || !kit.Equal(got, decode(t, `{"enabled":true}`)) {
		t.Fatalf("analytics read: %v %v", got, err)
	}

	if _, err = sec.Read(); err != nil {
		t.Fatal(err)
	}

	if _, err = sec.Write(map[string]any{"flows": []any{}, "flowExecution": map[string]any{"mode": "DEFAULT"}}); err != nil {
		t.Fatal(err)
	}

	var sent map[string]any
	_ = json.Unmarshal(put, &sent)

	if flows, ok := sent["flows"].([]any); !ok || sent["name"] != "n" || len(flows) != 0 || sent["analytics"] == nil {
		t.Fatalf("PUT body %s", put)
	}

	an, _ := kit.APIDefSection(f, "a1", "analytics")
	_, _ = an.Read()

	if _, err = an.Write(map[string]any{"enabled": false}); err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(string(put), `"analytics":{"enabled":false}`) {
		t.Fatalf("PUT body %s", put)
	}

	if _, err = kit.APIDefSection(f, "a1", "plans"); clierr.Classify(err).ExitCode() != 2 {
		t.Fatalf("unknown section: %v", err)
	}
}

func TestAPIDefSectionStaleETagIsAConflict(t *testing.T) {
	var put []byte

	f := apiDefFactory(storedDef, client.MapHTTPError(412, nil), &put)
	sec, _ := kit.APIDefSection(f, "a1", "flows")
	_, _ = sec.Read()

	_, err := sec.Write(map[string]any{"flows": []any{}})
	if ce := clierr.Classify(err); ce.ExitCode() != 6 || !strings.Contains(ce.Message, "changed since gctl read it") {
		t.Fatalf("412: %v", err)
	}

	f = apiDefFactory(storedDef, client.MapHTTPError(500, nil), &put)
	sec, _ = kit.APIDefSection(f, "a1", "flows")
	_, _ = sec.Read()

	if _, err = sec.Write(map[string]any{"flows": []any{}}); clierr.Classify(err).ExitCode() == 6 {
		t.Fatalf("500 must not be a conflict: %v", err)
	}

	f = apiDefFactory(`[]`, nil, &put)
	if _, err = kit.APIDefRead(f, "a1", "flows"); err == nil {
		t.Fatal("a definition that is not an object must fail")
	}
}

func TestNormalizeAnalyticsFillsLoggingSwitches(t *testing.T) {
	var put []byte

	f := apiDefFactory(storedDef, nil, &put)
	sec, _ := kit.APIDefSection(f, "a1", "analytics")

	got, err := sec.Normalize(decode(t, `{"analytics":{"enabled":true,"logging":{"content":{"payload":true}}}}`))
	if err != nil {
		t.Fatal(err)
	}

	want := decode(t, `{"enabled":true,"logging":{"content":{"payload":true,"headers":false,"messageHeaders":false,
		"messagePayload":false,"messageMetadata":false},"mode":{"entrypoint":false,"endpoint":false},
		"phase":{"request":false,"response":false}}}`)
	if !kit.Equal(got, want) {
		t.Fatalf("normalized %s", kit.Canonical(got))
	}

	if _, err = sec.Normalize(decode(t, `[]`)); clierr.Classify(err).ExitCode() != 2 {
		t.Fatalf("list: %v", err)
	}

	if _, err = sec.Project(decode(t, `[]`)); clierr.Classify(err).ExitCode() != 2 {
		t.Fatalf("project list: %v", err)
	}
}
