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

package kit

import (
	"fmt"
	"regexp"
	"strconv"

	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/factory"
)

// RateLimitFlowName is the name of the flow --rate-limit adds.
const RateLimitFlowName = "rate-limit"

var rateLimitRE = regexp.MustCompile(`^([1-9][0-9]{0,8})/([smh])$`)

var rateLimitUnits = map[string]string{"s": "SECONDS", "m": "MINUTES", "h": "HOURS"}

// RateLimit is a parsed --rate-limit <N>/<s|m|h>: Limit calls per one
// Unit (SECONDS, MINUTES or HOURS).
type RateLimit struct {
	Limit int
	Unit  string
}

// ParseRateLimit parses --rate-limit (e.g. 5/m). An empty value is the
// zero RateLimit.
func ParseRateLimit(v string) (RateLimit, error) {
	if v == "" {
		return RateLimit{}, nil
	}

	m := rateLimitRE.FindStringSubmatch(v)
	if m == nil {
		return RateLimit{}, clierr.Usage("invalid --rate-limit %q: want <N>/<s|m|h>, e.g. 5/m", clierr.Sanitize(v))
	}

	n, _ := strconv.Atoi(m[1])

	return RateLimit{Limit: n, Unit: rateLimitUnits[m[2]]}, nil
}

// IsZero reports that no rate limit was asked for.
func (r RateLimit) IsZero() bool { return r.Limit == 0 }

// String is the limit for a plan note: "5 per 1 MINUTES".
func (r RateLimit) String() string { return fmt.Sprintf("%d per 1 %s", r.Limit, r.Unit) }

// Flow is the V4 flow of the limit: one rate-limit step on every request.
// It has no selector: an MCP proxy refuses an HTTP path selector (4.14.3:
// "contains selectors that couldn't apply to mcp-proxy API"), and a flow
// without one matches every request of any API type.
func (r RateLimit) Flow() map[string]any {
	return map[string]any{
		"name": RateLimitFlowName, "enabled": true, "selectors": []any{},
		"request": []any{map[string]any{
			"name": "Rate Limiting", "enabled": true, "policy": "rate-limit",
			"configuration": map[string]any{"rate": map[string]any{
				"limit": r.Limit, "periodTime": 1, "periodTimeUnit": r.Unit,
			}},
		}},
	}
}

// AppendV4Flow adds flow to the flows of the management v2 definition of
// API id the way 'set --section flows' writes them: read with its entity
// tag, PUT back with If-Match (the rest of the definition as read), read
// back (exit 6 when the flow does not read back). A change the flows
// classifier (EscalateV4Flows) finds dangerous is refused before the PUT:
// AppendV4Flow is for flows whose addition is a write.
func AppendV4Flow(f *factory.Factory, id string, flow map[string]any) error {
	sec, err := APIDefSection(f, id, "flows")
	if err != nil {
		return err
	}

	_, before, err := readSection(sec)
	if err != nil {
		return err
	}

	b, _ := before.(map[string]any)
	flows := append(append([]any{}, asSlice(b["flows"])...), flow)

	want, err := NormalizeV4Flows(map[string]any{"flows": flows, "flowExecution": b["flowExecution"]})
	if err != nil {
		return err
	}

	want = CompleteV4Flows(before, want)

	if reasons := EscalateV4Flows(before, want); len(reasons) > 0 {
		return clierr.Invalid("adding the %q flow would be a dangerous flows change (%s): nothing was written",
			clierr.Sanitize(Str(flow, "name")), clierr.Sanitize(reasons[0]))
	}

	if _, err = sec.Write(want); err != nil {
		return err
	}

	_, got, err := readSection(sec)
	if err != nil {
		return err
	}

	if !ReadBackHolds(want, got) {
		return ReadBackMismatch("the flows section read back does not hold the " + Str(flow, "name") + " flow")
	}

	return nil
}
