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

// Package proxysub holds --subscribe, --client-id and --key-file of the
// AI proxy creates ('ai llm-proxy create', 'ai mcp-proxy create'): after
// the proxy and its plan exist, subscribe an application to that plan
// (creating the application the way 'ai application create' does when none
// has the name), and write the subscription's API key to a new 0600 file
// the way 'ai subscription key reveal' does. Everything is checked before
// the create sends anything.
package proxysub

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"gravitee.io/gctl/cmd/ai/application"
	"gravitee.io/gctl/cmd/ai/subscription"
	"gravitee.io/gctl/internal/aicmd"
	"gravitee.io/gctl/internal/aiop"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/factory"
	"gravitee.io/gctl/internal/gamma"
	"gravitee.io/gctl/internal/secretout"
)

// Flags are --subscribe, --client-id and --key-file.
type Flags struct {
	App, ClientID, KeyFile string
}

// Help is the help sentence of the three flags, for a create's Long.
const Help = " --subscribe <application name or id> then subscribes that application to the new plan (an application " +
	"name no active application has is created first, as 'gctl ai application create' does) and reports " +
	"applicationId and subscriptionId; a keyless plan takes no subscription. On a JWT or OAuth2 plan the application " +
	"is identified by its client_id: --client-id sets the client_id of the application --subscribe creates (an " +
	"existing application must already have it). On an API key plan, --key-file <path> writes the subscription's " +
	"API key to a new 0600 file (never printed; an existing path or a symbolic link is refused before anything is " +
	"sent), as 'gctl ai subscription key reveal' does: revealing a key is dangerous, so --key-file makes the plan " +
	"dangerous."

// Add registers the flags on a create leaf. --key-file escalates the run to
// dangerous.
func Add(cmd *cobra.Command, fl *Flags) {
	cmd.Flags().StringVar(&fl.App, "subscribe", "",
		"After the create, subscribe this application (name or id; an unknown name is created) to the new plan")
	cmd.Flags().StringVar(&fl.ClientID, "client-id", "",
		"With --subscribe on a JWT or OAuth2 plan: the client_id of the application --subscribe creates")
	cmd.Flags().StringVar(&fl.KeyFile, "key-file", "",
		"With --subscribe on an API key plan: write the subscription's API key to this new 0600 file (never printed; dangerous)")
	cmdmeta.FlagEscalates(cmd.Flags(), "key-file", cmdmeta.TierDangerous)
}

// Plan is a checked --subscribe: the application it uses or creates and
// the plan items and notes of the steps after the create.
type Plan struct {
	fl       Flags
	t        gamma.ProxyType
	planName string
	// app is the existing application; nil when body creates one.
	app  map[string]any
	body map[string]any
}

var uuidRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// planSecurity maps the security type of a create body's plan to the one
// the checks use.
var planSecurity = map[string]string{"API_KEY": "API_KEY", "KEY_LESS": "KEY_LESS", "KEYLESS": "KEY_LESS",
	"JWT": "JWT", "OAUTH2": "OAUTH2", "MTLS": "MTLS"}

// Prepare checks the flags against the plans of the create body (doc's
// "plans": exactly one is needed) and resolves the application. It returns
// nil when --subscribe is not given. Nothing is sent but reads.
func Prepare(f *factory.Factory, fl Flags, t gamma.ProxyType, doc map[string]any) (*Plan, error) {
	if fl.App == "" {
		if fl.ClientID != "" || fl.KeyFile != "" {
			return nil, clierr.Usage("--client-id and --key-file apply with --subscribe only")
		}

		return nil, nil
	}

	plans, _ := doc["plans"].([]any)
	if len(plans) != 1 {
		return nil, clierr.Usage("--subscribe needs a create with exactly one plan; this one has %d", len(plans)).
			WithHint("subscribe after the create with 'gctl ai subscription create --api <apiId> --plan <planId> --application <id>'")
	}

	plan, _ := plans[0].(map[string]any)
	sec := planSecurity[strings.ToUpper(aiop.Str(plan, "security.type"))]

	if err := checkFlags(fl, sec); err != nil {
		return nil, err
	}

	p := &Plan{fl: fl, t: t, planName: aiop.Str(plan, "name")}

	app, err := findApp(f, fl.App)
	if err != nil {
		return nil, err
	}

	if app == nil {
		if uuidRE.MatchString(fl.App) {
			return nil, clierr.NotFound("no application has the id %q", clierr.Sanitize(fl.App)).
				WithHint("pass the name of an application to create it, or list them with 'gctl ai application list'")
		}

		if (sec == "JWT" || sec == "OAUTH2") && fl.ClientID == "" {
			return nil, clierr.Usage("--subscribe creates the application %q for a %s plan: pass --client-id, the "+
				"client_id its tokens carry", clierr.Sanitize(fl.App), sec)
		}

		p.body = application.Body(fl.App, fl.App, fl.ClientID)

		return p, nil
	}

	if err := checkApp(app, fl, sec); err != nil {
		return nil, err
	}

	p.app = app

	return p, nil
}

// checkFlags checks --client-id and --key-file against the plan security.
func checkFlags(fl Flags, sec string) error {
	switch {
	case sec == "KEY_LESS":
		return clierr.Usage("--subscribe: a keyless plan takes no subscription")
	case fl.KeyFile != "" && sec != "API_KEY":
		return clierr.Usage("--key-file applies to an API key plan only (this plan is %s)", strings.ToLower(orUnknown(sec)))
	case fl.ClientID != "" && sec != "JWT" && sec != "OAUTH2":
		return clierr.Usage("--client-id applies to a JWT or OAuth2 plan only (this plan is %s)", strings.ToLower(orUnknown(sec)))
	case fl.KeyFile != "":
		return secretout.CheckPath(fl.KeyFile)
	}

	return nil
}

func orUnknown(s string) string {
	if s == "" {
		return "of an unknown security type"
	}

	return s
}

// findApp returns the active application the value names: by id when it
// is a UUID, else by exact name; nil when there is none.
func findApp(f *factory.Factory, v string) (map[string]any, error) {
	id := v

	if !uuidRE.MatchString(v) {
		app, err := application.FindByName(f, v)
		if err != nil || app == nil {
			return nil, err
		}

		id = aiop.Str(app, "id")
	}

	raw, err := f.APIM().GetApplication(id)
	if err != nil {
		if clierr.Classify(err).ExitCode() == 5 && uuidRE.MatchString(v) {
			return nil, nil
		}

		return nil, err
	}

	app, err := aiop.Decode(raw)
	if err != nil {
		return nil, err
	}

	if st := aiop.Str(app, "status"); st != "" && st != "ACTIVE" {
		return nil, clierr.Conflict("application %q is %s", clierr.Sanitize(v), clierr.Sanitize(st))
	}

	return app, nil
}

// checkApp checks an existing application against --client-id and the
// plan: a JWT or OAuth2 plan needs its client_id.
func checkApp(app map[string]any, fl Flags, sec string) error {
	cid := application.ClientID(app)
	name := clierr.Sanitize(aiop.Str(app, "name"))

	switch {
	case fl.ClientID != "" && cid != fl.ClientID:
		return clierr.Conflict("application %q exists with another client_id: --client-id sets the client_id of an "+
			"application --subscribe creates only", name).
			WithHint("leave --client-id out to use it as it is, or pass the name of a new application")
	case (sec == "JWT" || sec == "OAUTH2") && cid == "":
		return clierr.Usage("application %q has no client_id: a %s plan identifies the calling application by it", name, sec).
			WithHint("pass the name of a new application with --client-id, or set it with 'gctl apim application update'")
	}

	return nil
}

// Tier is the plan tier the subscription steps need: dangerous with
// --key-file (it reveals a key), else write.
func (p *Plan) Tier() string {
	if p != nil && p.fl.KeyFile != "" {
		return cmdmeta.TierDangerous
	}

	return cmdmeta.TierWrite
}

// appRef names the application in plan text.
func (p *Plan) appRef() string {
	if p.app != nil {
		return fmt.Sprintf("%s (%s)", aiop.Str(p.app, "name"), aiop.Str(p.app, "id"))
	}

	return aiop.Str(p.body, "name")
}

// Items are the plan items of the steps after the create, on the proxy
// apiRef ("<new>").
func (p *Plan) Items(apiRef string) []aicmd.PlanItem {
	if p == nil {
		return nil
	}

	var items []aicmd.PlanItem
	if p.app == nil {
		items = append(items, application.CreateItem(p.body))
	}

	items = append(items, aicmd.PlanItem{
		Action: "subscribe", Method: http.MethodPost, Path: aiop.P(aiop.AIM, p.t.Collection(), apiRef, "subscriptions"),
		Kind: "Subscription", Description: "application " + p.appRef() + " to the new plan " + p.planName,
	})

	if p.fl.KeyFile != "" {
		items = append(items, aicmd.PlanItem{
			Action: "reveal", Method: http.MethodGet, Path: aiop.P(aiop.V2, "apis", apiRef, "subscriptions", "<new>", "api-keys"),
			Kind: "ApiKey", Description: "write the subscription's API key to " + p.fl.KeyFile,
		})
	}

	return items
}

// Notes are the plan notes of the steps after the create.
func (p *Plan) Notes() []string {
	if p == nil {
		return nil
	}

	notes := []string{"--subscribe: application " + p.appRef() + " is subscribed to the new plan; the server accepts " +
		"a subscription made by the API owner at once, also on a plan that validates subscriptions manually"}

	if p.app == nil {
		n := "--subscribe: no active application is named " + aiop.Str(p.body, "name") + ": it is created (as 'gctl ai application create' does)"
		if p.fl.ClientID != "" {
			n += " with client_id " + p.fl.ClientID
		}

		notes = append(notes, n)
	}

	if p.fl.KeyFile != "" {
		notes = append(notes, "dangerous: --key-file reveals the subscription's API key: it is written to "+p.fl.KeyFile+
			" (a new 0600 file) and never printed")
	}

	return notes
}

// Run subscribes the application to the plan of the new proxy apiID (the
// one plan of the create), creating the application first when needed,
// writes the key file, and returns the result fields. An error names the
// proxy: it exists.
func (p *Plan) Run(f *factory.Factory, apiID string) (map[string]any, error) {
	if p == nil {
		return nil, nil
	}

	planID, err := p.newPlan(f, apiID)
	if err != nil {
		return nil, p.failed(apiID, "", err)
	}

	fields := map[string]any{"planId": planID}

	app := p.app
	if app == nil {
		if app, err = application.Create(f, p.body); err != nil {
			return nil, p.failed(apiID, planID, err)
		}
	}

	appID := aiop.Str(app, "id")
	fields["applicationId"], fields["applicationCreated"] = appID, p.app == nil

	sub, err := subscription.Create(f, p.t, apiID, planID, appID)
	if err != nil {
		return nil, p.failed(apiID, planID, err)
	}

	fields["subscriptionId"], fields["subscriptionState"] = sub.ID, sub.Fields["state"]

	if p.fl.KeyFile == "" {
		return fields, nil
	}

	if sub.Fields["state"] != "ACCEPTED" {
		return nil, clierr.Conflict("subscription %s is %v, not ACCEPTED: it has no API key to write yet", sub.ID, sub.Fields["state"]).
			WithHint(fmt.Sprintf("the proxy %s and the subscription exist: accept it with 'gctl ai subscription accept --api %s %s', "+
				"then write the key with 'gctl ai subscription key reveal --api %s %s -f %s'", apiID, apiID, sub.ID, apiID, sub.ID, p.fl.KeyFile))
	}

	secret, keyID, err := f.AI().RevealSubscriptionAPIKey(apiID, sub.ID, "")
	if err == nil {
		var n int
		if n, err = secret.WriteFile(p.fl.KeyFile, false); err == nil {
			fields["keyId"], fields["keyFile"], fields["keyFileBytes"] = keyID, p.fl.KeyFile, n

			return fields, nil
		}
	}

	return nil, clierr.Classify(err).WithHint(fmt.Sprintf("the proxy %s and subscription %s exist: write the key with "+
		"'gctl ai subscription key reveal --api %s %s -f <file>'", apiID, sub.ID, apiID, sub.ID))
}

// newPlan is the id of the plan the create made: the one plan of the
// proxy that is not CLOSED (named like the create's plan when it has a
// name), which must be PUBLISHED.
func (p *Plan) newPlan(f *factory.Factory, apiID string) (string, error) {
	raw, err := f.AI().ListProxyPlans(p.t, apiID)
	if err != nil {
		return "", err
	}

	plans, err := aiop.DecodeArray(raw)
	if err != nil {
		return "", err
	}

	var found []map[string]any

	for _, pl := range plans {
		if aiop.Str(pl, "status") != "CLOSED" && (p.planName == "" || aiop.Str(pl, "name") == p.planName) {
			found = append(found, pl)
		}
	}

	if len(found) != 1 {
		return "", clierr.Conflict("the new proxy has %d plan(s) named %q, not one", len(found), clierr.Sanitize(p.planName))
	}

	if st := aiop.Str(found[0], "status"); st != "PUBLISHED" {
		return "", clierr.Conflict("the new plan is %s: only a PUBLISHED plan takes subscriptions", clierr.Sanitize(st))
	}

	return aiop.Str(found[0], "id"), nil
}

// failed is a subscription step's error, with a hint that says the proxy
// exists and how to finish by hand.
func (p *Plan) failed(apiID, planID string, err error) error {
	plan := planID
	if plan == "" {
		plan = "<planId>"
	}

	return clierr.Classify(err).WithHint(fmt.Sprintf("the proxy %s exists, without the subscription: subscribe with "+
		"'gctl ai subscription create --api %s --plan %s --application <applicationId>' (plans: 'gctl ai plan list --api %s')",
		apiID, apiID, plan, apiID))
}
