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
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gravitee.io/gctl/internal/gamma"
)

// A refused credential whose subscription is paused or closed.
//
// On 4.14.3 (observed live) the gateway logs the API key of a PAUSED or
// CLOSED subscription exactly as an unknown or revoked key: status 401,
// GATEWAY_PLAN_UNRESOLVABLE, application "1" (Unknown), no plan, and the
// message "Unauthorized (No subscription was found for API Key: abcd***wxyz
// (plan: <plan name>))". The key cannot be matched to a subscription without
// reading the API keys, which gctl-ro refuses; so explain reads only the
// subscription statuses (GET {V2}/apis/{id}/subscriptions, a read gctl-ro
// allows):
//
//   - when the log names the application, the application's subscriptions
//     of the API: none ACCEPTED and one PAUSED or CLOSED is the cause;
//   - otherwise, when the message names the plan the key was refused for,
//     the PAUSED or CLOSED subscriptions of that plan (the plan id comes
//     from the API's plans, by exact name; the message itself is never
//     printed). The text says that an unknown or revoked key looks the same.
//
// A revoked or expired key of an ACCEPTED subscription is not detected: the
// gateway logs it like an unknown key, and only the key list tells them
// apart.

// Subscription cause codes.
const (
	CauseSubscriptionPaused = "SUBSCRIPTION_PAUSED"
	CauseSubscriptionClosed = "SUBSCRIPTION_CLOSED"
)

// Subscription statuses read.
const (
	subPaused   = "PAUSED"
	subClosed   = "CLOSED"
	subAccepted = "ACCEPTED"
)

// unknownApplication is the application id of a request no subscription
// was resolved for.
const unknownApplication = "1"

// Matched-by values of a Subscription.
const (
	MatchApplication = "application"
	MatchPlan        = "plan"
)

const evSubscription = "likelyCause.subscription.status"

// Subscription is the subscription a refusal is put down to. Every id has
// passed ValidID; the status is one of PAUSED and CLOSED.
type Subscription struct {
	ID            string `json:"id"`
	Status        string `json:"status"`
	PlanID        string `json:"planId,omitempty"`
	ApplicationID string `json:"applicationId,omitempty"`
	// MatchedBy is "application" when the log names the application, and
	// "plan" when only the plan the credential was refused for is known.
	MatchedBy string `json:"matchedBy"`
	// Others counts the other subscriptions found in the same status.
	Others int `json:"others,omitempty"`
}

func init() {
	causeText[CauseSubscriptionPaused] = "The credential was refused, and subscription %s of this API is PAUSED: the " +
		"gateway refuses the API key or token of a paused subscription as if it were unknown (an unknown or revoked " +
		"key is refused the same way). Check that the client uses this subscription's credential, and resume the " +
		"subscription if it should be served."
	causeText[CauseSubscriptionClosed] = "The credential was refused, and subscription %s of this API is CLOSED: " +
		"closing a subscription revokes its API keys (an unknown or revoked key is refused the same way). Check that " +
		"the client uses this subscription's credential; a closed subscription cannot be reopened, so subscribe again " +
		"and use the new credential."
}

// noSubscriptionRE reads the plan name of a 4.14 refusal message. The name
// is only compared with the API's plan names, never printed.
var noSubscriptionRE = regexp.MustCompile(`No subscription was found for .*\(plan: ([^()]{1,200})\)\)\s*$`)

// subscriptionCause returns the subscription cause of a refused request, or
// nil. Every read is best effort: an error leaves the cause as it was.
func subscriptionCause(svc gamma.Service, item map[string]any, l Log) *Cause {
	if (l.Status != 401 && l.Status != 403) || !ValidID(l.APIID) || !credentialRefusal(l.ErrorKey) {
		return nil
	}

	by, appIDs, planIDs := subscriptionScope(svc, item, l)
	if by == "" {
		return nil
	}

	statuses := []string{subPaused, subClosed}
	if by == MatchApplication {
		statuses = append(statuses, subAccepted)
	}

	data, err := svc.APISubscriptionsByStatus(l.APIID, statuses, planIDs, appIDs)
	if err != nil {
		return nil
	}

	items, _, err := decodePage(data)
	if err != nil {
		return nil
	}

	sub := pickSubscription(items, by)
	if sub == nil {
		return nil
	}

	code := CauseSubscriptionPaused
	if sub.Status == subClosed {
		code = CauseSubscriptionClosed
	}

	evidence := []string{evErrorKey, evStatus, evSubscription}
	if by == MatchApplication {
		evidence = append(evidence, "log.application.id")
	}

	return &Cause{Code: code, Text: fmt.Sprintf(causeText[code], sub.ID), Evidence: evidence, Subscription: sub}
}

// subscriptionScope says which subscriptions to read: the application's
// when the log names it, else the plan's (from the log, or the plan the
// refusal message names). by is "" when neither is known.
func subscriptionScope(svc gamma.Service, item map[string]any, l Log) (by string, appIDs, planIDs []string) {
	if a := l.Application; a != nil && a.ID != unknownApplication && ValidID(a.ID) {
		return MatchApplication, []string{a.ID}, nil
	}

	id := ""
	if l.Plan != nil && ValidID(l.Plan.ID) {
		id = l.Plan.ID
	} else if msg, _ := item["message"].(string); msg != "" {
		if m := noSubscriptionRE.FindStringSubmatch(msg); m != nil {
			id = planByName(svc, l.APIID, m[1])
		}
	}

	if id == "" {
		return "", nil, nil
	}

	return MatchPlan, nil, []string{id}
}

// credentialRefusal reports whether an errorKey is a refused credential.
func credentialRefusal(key string) bool {
	return key == planUnresolvableErrorKey || strings.Contains(key, "API_KEY") || strings.Contains(key, "SUBSCRIPTION")
}

// planByName returns the id of the API's one plan named name, or "".
func planByName(svc gamma.Service, apiID, name string) string {
	data, err := svc.APIPlans(apiID)
	if err != nil {
		return ""
	}

	plans, _, err := decodePage(data)
	if err != nil {
		return ""
	}

	found := ""

	for _, p := range plans {
		if n, _ := p["name"].(string); n != name {
			continue
		}

		id, _ := p["id"].(string)
		if found != "" || !ValidID(id) {
			return ""
		}

		found = id
	}

	return found
}

// pickSubscription chooses the subscription to name: none when the
// application has an ACCEPTED one, else the most recent PAUSED one, else the
// most recent CLOSED one.
func pickSubscription(items []map[string]any, by string) *Subscription {
	byStatus := map[string][]map[string]any{}

	for _, it := range items {
		st, _ := it["status"].(string)
		id, _ := it["id"].(string)

		if ValidID(id) {
			byStatus[st] = append(byStatus[st], it)
		}
	}

	if len(byStatus[subAccepted]) > 0 {
		return nil
	}

	for _, st := range []string{subPaused, subClosed} {
		list := byStatus[st]
		if len(list) == 0 {
			continue
		}

		when := map[string]string{subPaused: "pausedAt", subClosed: "closedAt"}[st]
		sort.SliceStable(list, func(i, j int) bool { return stamp(list[i], when) > stamp(list[j], when) })

		it := list[0]
		id, _ := it["id"].(string)

		return &Subscription{ID: id, Status: st, PlanID: refID(it["plan"]), ApplicationID: refID(it["application"]),
			MatchedBy: by, Others: len(list) - 1}
	}

	return nil
}

// stamp is the time an item entered its status (RFC 3339, sortable as text),
// or its last update.
func stamp(it map[string]any, key string) string {
	if s, ok := it[key].(string); ok && s != "" {
		return s
	}

	s, _ := it["updatedAt"].(string)

	return s
}

// refID is the id of a {"id": …} reference when it is a valid id.
func refID(v any) string {
	m, _ := v.(map[string]any)
	id, _ := m["id"].(string)

	if !ValidID(id) {
		return ""
	}

	return id
}
