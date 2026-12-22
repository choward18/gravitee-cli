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

package subscription

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/spf13/cobra"

	"gravitee.io/gctl/internal/aicmd"
	"gravitee.io/gctl/internal/aiop"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/factory"
	"gravitee.io/gctl/internal/gamma"
	"gravitee.io/gctl/internal/secretout"
)

func newRotateCmd(f *factory.Factory) *cobra.Command {
	var (
		file    string
		confirm aicmd.ConfirmOpts
	)

	cmd := &cobra.Command{
		Use:   "rotate <subId> -f <file>",
		Short: "Issue a new API key, revoke the previous ones and write the new key to a new file",
		Long: "Rotate the API key of an ACCEPTED or PAUSED subscription in one run: issue a new key (what 'key renew' " +
			"does), revoke every key that was active before it at once (what 'key revoke' does; callers that still " +
			"use one are refused, and it cannot be undone), then write the new key to a new file with mode 0600 (what " +
			"'key reveal' does: the key is never printed, stdout carries only the path and the byte count). The file " +
			"is checked first: an existing path or a symbolic link is refused before any request. Dangerous (it " +
			"reveals a key and revokes keys): the plan lists each request and needs --confirm. Each run issues " +
			"another key. When a step after the renew fails, the error names the new key: write it with 'key reveal " +
			"--key <keyId>' and revoke the rest with 'key revoke'.",
		Example: "  gctl ai subscription key rotate --api " + exampleAPI + " " + exampleSub + " -f ./new-key.txt --dry-run -o json\n" +
			"  gctl ai subscription key rotate --api " + exampleAPI + " " + exampleSub + " -f ./new-key.txt --confirm <token>",
		Args: aicmd.ExactArgs("subId"),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runRotate(f, cmd, args[0], file, confirm)
		},
	}

	cmd.Flags().StringVarP(&file, "file", "f", "", "New file to write the new key to (required; an existing path or a symbolic link is refused)")
	writeLeaf(cmd, &confirm, cmdmeta.TierDangerous, false)
	cmd.Flags().Lookup("api").Usage = "The API id of the LLM, MCP or A2A proxy (required)"

	return cmd
}

// activeKeys are the ids of the keys of k that are neither revoked nor
// expired, in the order listed.
func activeKeys(k *apiKeys) []string {
	var ids []string

	for _, it := range k.items {
		if aiop.Str(it, "revoked") != "true" && aiop.Str(it, "expired") != "true" {
			ids = append(ids, aiop.Str(it, "id"))
		}
	}

	return ids
}

func runRotate(f *factory.Factory, cmd *cobra.Command, subID, file string, confirm aicmd.ConfirmOpts) error {
	if err := aiop.RequireFlag("file", file); err != nil {
		return err
	}

	if err := secretout.CheckPath(file); err != nil {
		return err
	}

	apiID := apiFlag(cmd)

	s, err := loadSub(f, apiID, subID)
	if err != nil {
		return err
	}

	// 4.14.3: the renew answers 400 "should be paused or accepted" otherwise.
	if st := aiop.Str(s.m, "status"); st != statusAccepted && st != statusPaused {
		return clierr.Conflict("subscription %q is %s: only an ACCEPTED or PAUSED subscription gets a new key",
			clierr.Sanitize(subID), clierr.Sanitize(st))
	}

	keys, err := loadKeys(f, apiID, subID)
	if err != nil {
		return err
	}

	old := activeKeys(keys)

	w := &aiop.Write{F: f, Cmd: cmd, Opts: confirm, Tier: cmdmeta.TierDangerous}
	w.Items = rotateItems(s.t, apiID, subID, file, old, s.raw, keys.raw)
	w.Notes = []string{
		"the new key is written to a new 0600 file and never printed",
		"dangerous: the new key is revealed (written to " + file + ")",
	}

	if len(old) == 0 {
		w.Notes = append(w.Notes, "the subscription has no active key: nothing is revoked")
	} else {
		w.Notes = append(w.Notes, fmt.Sprintf("dangerous: revokes %d previously active key(s) at once (%s): callers that "+
			"still use them are refused, and revocation cannot be undone", len(old), strings.Join(old, ", ")))
	}

	return w.Run(func() (aicmd.Action, error) { return rotate(f, s.t, apiID, subID, file, old) })
}

// rotateItems are the plan items of a rotation: the renew, one revoke per
// previously active key, and the write of the new key.
func rotateItems(t gamma.ProxyType, apiID, subID, file string, old []string, sub, keys []byte) []aicmd.PlanItem {
	items := []aicmd.PlanItem{{
		Action: "renew", Method: http.MethodPost, Path: keyPath(t, apiID, subID, "_renew"), Kind: "ApiKey",
		Description: "issue a new API key", BeforeDigest: aicmd.BeforeDigest(sub),
	}}

	for _, id := range old {
		items = append(items, aicmd.PlanItem{
			Action: "revoke", Method: http.MethodPost, Path: keyPath(t, apiID, subID, id, gamma.KeyRevoke), Kind: "ApiKey",
			ID: id, Description: "revoke the previous key " + id, BeforeDigest: aicmd.BeforeDigest(keys),
		})
	}

	return append(items, aicmd.PlanItem{
		Action: "reveal", Method: http.MethodGet, Path: aiop.P(aiop.V2, "apis", apiID, "subscriptions", subID, "api-keys"),
		Kind: "ApiKey", ID: "<new>", Description: "write the new key to " + file,
	})
}

// rotate issues the new key, revokes the old ones, writes the new key to
// file and reads the keys back.
func rotate(f *factory.Factory, t gamma.ProxyType, apiID, subID, file string, old []string) (aicmd.Action, error) {
	data, err := f.AI().RenewProxySubscriptionKey(t, apiID, subID)
	if err != nil {
		return aicmd.Action{}, err
	}

	m, err := aiop.Decode(data)
	if err != nil {
		return aicmd.Action{}, err
	}

	newID := aiop.Str(m, "id")
	if newID == "" {
		return aicmd.Action{}, clierr.Invalid("the renew answered without a key id: no key was revoked").
			WithHint("list the keys with 'gctl ai subscription get --api " + apiID + " " + subID + " -o json'")
	}

	after := func(err error, what string) error {
		return clierr.Classify(err).WithHint(fmt.Sprintf("new key %s was issued, but %s: write it with 'gctl ai subscription "+
			"key reveal --api %s %s --key %s -f <file>' and revoke what is left with 'gctl ai subscription key revoke'",
			newID, what, apiID, subID, newID))
	}

	for _, id := range old {
		if _, err := f.AI().ProxySubscriptionKeyAction(t, apiID, subID, id, gamma.KeyRevoke, nil); err != nil {
			return aicmd.Action{}, after(err, "revoking key "+id+" failed")
		}
	}

	secret, _, err := f.AI().RevealSubscriptionAPIKey(apiID, subID, newID)
	if err != nil {
		return aicmd.Action{}, after(err, "reading it failed")
	}

	n, err := secret.WriteFile(file, false)
	if err != nil {
		return aicmd.Action{}, after(err, "writing it to the file failed")
	}

	if err := rotatedReadBack(f, apiID, subID, newID, old); err != nil {
		return aicmd.Action{}, err
	}

	revoked := old
	if revoked == nil {
		revoked = []string{}
	}

	return aicmd.Action{ID: newID, Status: "rotated", Fields: map[string]any{
		"apiId": apiID, "subscriptionId": subID, "revokedKeys": revoked, "path": file, "bytes": n,
	}}, nil
}

// rotatedReadBack checks that the new key is listed and usable and that
// every old key is revoked (or expired: 4.14.3 keeps an expired key
// revoked=false).
func rotatedReadBack(f *factory.Factory, apiID, subID, newID string, old []string) error {
	keys, err := loadKeys(f, apiID, subID)
	if err != nil {
		return err
	}

	k := keys.find(newID)
	if k == nil || aiop.Str(k, "revoked") == "true" || aiop.Str(k, "expired") == "true" {
		return aiop.Mismatch("api key "+newID, "active", "absent, revoked or expired")
	}

	for _, id := range old {
		k := keys.find(id)
		if k != nil && aiop.Str(k, "revoked") != "true" && aiop.Str(k, "expired") != "true" {
			return aiop.Mismatch("api key "+id, "revoked", "active")
		}
	}

	return nil
}
