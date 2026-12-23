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

package explain

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"gravitee.io/gctl/internal/client"
	"gravitee.io/gctl/internal/gamma"
	"gravitee.io/gctl/internal/testutil/gammafake"
)

const (
	subPlansGet = "GET /management/v2/organizations/DEFAULT/environments/DEFAULT/apis/" + gammafake.ExplainSubAPI + "/plans"
	subListGet  = "GET /management/v2/organizations/DEFAULT/environments/DEFAULT/apis/" + gammafake.ExplainSubAPI + "/subscriptions"
)

// Fake: the API key of a paused subscription is logged like an unknown key
// (application unknown, plan named only in the message). explain finds the
// plan by its name and names the newest PAUSED subscription of it, in
// gctl-ro, with reads only; the message is never printed.
func TestSubscriptionPausedByPlan(t *testing.T) {
	e := newEnv(t)
	e.f.ReadOnly = true
	e.f.Client = client.NewReadOnlyGuard(e.rec, client.ROPostAllowList)

	r := mustRun(t, e, gammafake.ExplainTxSubPaused)

	c := r.LikelyCause
	if c.Code != CauseSubscriptionPaused || c.Subscription == nil || c.Subscription.ID != gammafake.ExplainSubPausedID ||
		c.Subscription.Status != "PAUSED" || c.Subscription.MatchedBy != MatchPlan || c.Subscription.Others != 1 ||
		c.Subscription.PlanID != "plan-gold" || c.Subscription.ApplicationID != "app-paused" {
		t.Fatalf("cause = %+v %+v", c, c.Subscription)
	}

	if !strings.Contains(c.Text, gammafake.ExplainSubPausedID) || !strings.Contains(c.Text, "Check ") {
		t.Fatalf("text = %q", c.Text)
	}

	if out := e.out.String(); strings.Contains(out, gammafake.ExplainSubMaskedKey) || strings.Contains(out, "No subscription") {
		t.Fatalf("the server message reached the output:\n%s", out)
	}

	checkPlanReads(t, e)

	if next := strings.Join(r.Next, "\n"); !strings.Contains(next, "gctl-ro apim subscription get "+gammafake.ExplainSubPausedID+" --api "+gammafake.ExplainSubAPI) {
		t.Fatalf("next = %v", r.Next)
	}

	// Text output names it too.
	e.f.OutputFormat = "table"
	if code := e.run(t, gammafake.ExplainTxSubPaused); code != 0 || !strings.Contains(e.out.String(), "SUBSCRIPTION  "+gammafake.ExplainSubPausedID+" PAUSED") {
		t.Fatalf("text: exit %d\n%s", code, e.out.String())
	}
}

// checkPlanReads: the two searches, then the plans and the PAUSED and
// CLOSED subscriptions of the plan; never an API key.
func checkPlanReads(t *testing.T, e *env) {
	t.Helper()

	want := []string{v2Search, gammaSearch, subPlansGet, subListGet}
	if got := e.calls(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("calls = %v, want %v", got, want)
	}

	if len(e.rec.MutatingCalls()) != 2 {
		t.Fatalf("more than the two searches were POSTs: %v", e.calls())
	}

	for _, call := range e.rec.Calls() {
		if strings.Contains(call.Path, "api-keys") || strings.Contains(call.Path, "apikeys") {
			t.Fatalf("explain read API keys: %s", call.Path)
		}

		if strings.HasSuffix(call.Path, "/subscriptions") &&
			(!strings.Contains(call.Query, "statuses=PAUSED%2CCLOSED") || !strings.Contains(call.Query, "planIds=plan-gold")) {
			t.Fatalf("subscription read %s", call)
		}
	}
}

// Fake: when the log names the application, its subscriptions of the API
// decide: only a CLOSED one is SUBSCRIPTION_CLOSED; an ACCEPTED one keeps
// the plan cause.
func TestSubscriptionClosedByApplication(t *testing.T) {
	e := newEnv(t)

	r := mustRun(t, e, gammafake.ExplainTxSubClosed)
	if c := r.LikelyCause; c.Code != CauseSubscriptionClosed || c.Subscription == nil || c.Subscription.ID != gammafake.ExplainSubClosedID ||
		c.Subscription.MatchedBy != MatchApplication || !strings.Contains(strings.Join(c.Evidence, ","), "log.application.id") {
		t.Fatalf("cause = %+v", c)
	}

	if got := e.calls(); len(got) != 3 || got[2] != subListGet {
		t.Fatalf("calls = %v", got)
	}

	r = mustRun(t, e, gammafake.ExplainTxSubActive)
	if r.LikelyCause.Code != CausePlanUnresolvable || r.LikelyCause.Subscription != nil {
		t.Fatalf("an application with an ACCEPTED subscription: %+v", r.LikelyCause)
	}
}

// Fake: a request without a credential is no subscription matter (no read
// beyond the searches), and a subscription read that fails keeps the plan
// cause.
func TestSubscriptionCauseFallsBack(t *testing.T) {
	e := newEnv(t)

	r := mustRun(t, e, gammafake.ExplainTxSubBare)
	if r.LikelyCause.Code != CausePlanUnresolvable || len(e.calls()) != 2 {
		t.Fatalf("no credential: %+v, calls %v", r.LikelyCause, e.calls())
	}

	e.fake.Fault(http.MethodGet, "/management/v2/organizations/{org}/environments/{env}/apis/"+gammafake.ExplainSubAPI+"/subscriptions",
		gammafake.Fault{Status: 403, Body: []byte(`{"message":"forbidden","httpStatus":403}`), Times: 1})

	if r := mustRun(t, e, gammafake.ExplainTxSubPaused); r.LikelyCause.Code != CausePlanUnresolvable {
		t.Fatalf("failed read: %+v", r.LikelyCause)
	}
}

// The selection rules on a mock: two plans with the refused name are
// ambiguous, an invalid id is never named, a success is no refusal, and an
// application with no PAUSED or CLOSED subscription has no cause.
func TestSubscriptionCauseRules(t *testing.T) {
	m := &gamma.MockService{}
	m.APIPlansFunc = func(string) ([]byte, error) {
		return []byte(`{"data":[{"id":"p1","name":"Gold"},{"id":"p2","name":"Gold"},{"id":"p3","name":"Free"}]}`), nil
	}

	if id := planByName(m, "a1", "Gold"); id != "" {
		t.Fatalf("ambiguous name: %q", id)
	}

	if id := planByName(m, "a1", "Free"); id != "p3" {
		t.Fatalf("one plan: %q", id)
	}

	m.APIPlansFunc = func(string) ([]byte, error) { return nil, errors.New("boom") }
	if id := planByName(m, "a1", "Free"); id != "" {
		t.Fatalf("failed read: %q", id)
	}

	if s := pickSubscription([]map[string]any{{"id": "bad id", "status": "PAUSED"}}, MatchPlan); s != nil {
		t.Fatalf("invalid id named: %+v", s)
	}

	calls := 0
	m.APISubscriptionsByStatusFunc = func(string, []string, []string, []string) ([]byte, error) {
		calls++

		return []byte(`{"data":[]}`), nil
	}

	app := &Ref{ID: "app-1"}
	if c := subscriptionCause(m, nil, Log{Status: 200, APIID: "a1", Application: app, ErrorKey: planUnresolvableErrorKey}); c != nil || calls != 0 {
		t.Fatalf("a success: %+v, %d calls", c, calls)
	}

	if c := subscriptionCause(m, nil, Log{Status: 401, APIID: "a1", Application: app, ErrorKey: "JWT_INVALID_TOKEN"}); c != nil || calls != 0 {
		t.Fatalf("not a credential refusal: %+v, %d calls", c, calls)
	}

	if c := subscriptionCause(m, nil, Log{Status: 401, APIID: "a1", Application: app, ErrorKey: "API_KEY_INVALID"}); c != nil || calls != 1 {
		t.Fatalf("no paused or closed subscription: %+v, %d calls", c, calls)
	}
}
