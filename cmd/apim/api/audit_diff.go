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

package api

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"

	"gravitee.io/gctl/internal/cmdutil"
	"gravitee.io/gctl/internal/factory"
	"gravitee.io/gctl/internal/printer"
	"gravitee.io/gctl/internal/redact"
)

// The --diff form of `apim api audit`: each entry as its time, user, event
// and the fields it changed, decoded from its JSON patch (RFC 6902). The
// management API records only the new values (a patch holds no old value),
// so every change says its old value was not recorded. The patch comes from
// the service already redacted (secrets masked by key and by patch path), and
// the printer and the output writer redact again.

// maxLastAudit caps --last: one page of the audit.
const maxLastAudit = 100

// maxDiffValue is the longest value a text diff line shows, in runes.
const maxDiffValue = 120

// notRecorded is what a change shows in place of its old value.
const notRecorded = "old value not recorded"

// auditDiffEntry is one audit entry in the --diff form.
type auditDiffEntry struct {
	Changes []auditChange `json:"changes"`
	ID      string        `json:"id"`
	Time    string        `json:"time"`
	Event   string        `json:"event"`
	// User is the display name the audit recorded (its id when it has none).
	User   string `json:"user"`
	UserID string `json:"userId,omitempty"`
	// Note says why Changes is empty when the entry has a patch that cannot
	// be read (it is masked whole).
	Note string `json:"note,omitempty"`
}

// auditChange is one operation of the patch: the field (path), what was
// done to it (op), the new value (value; none for remove), and the source
// of a copy or move (from). Old is always null: OldRecorded is false.
type auditChange struct {
	Old         any             `json:"old"`
	Value       json.RawMessage `json:"value,omitempty"`
	Op          string          `json:"op"`
	Path        string          `json:"path"`
	From        string          `json:"from,omitempty"`
	OldRecorded bool            `json:"oldRecorded"`
}

// auditDiff decodes audit entries into the --diff form.
func auditDiff(items []json.RawMessage) []auditDiffEntry {
	out := make([]auditDiffEntry, 0, len(items))

	for _, raw := range items {
		var e struct {
			ID        string `json:"id"`
			Event     string `json:"event"`
			CreatedAt any    `json:"createdAt"`
			Patch     string `json:"patch"`
			User      struct {
				ID          string `json:"id"`
				DisplayName string `json:"displayName"`
			} `json:"user"`
		}

		if json.Unmarshal(raw, &e) != nil {
			continue
		}

		var m map[string]any

		_ = json.Unmarshal(raw, &m)

		entry := auditDiffEntry{ID: e.ID, Event: e.Event, Time: cmdutil.TimestampField(m, "createdAt"),
			User: e.User.DisplayName, UserID: e.User.ID, Changes: []auditChange{}}
		if entry.User == "" {
			entry.User = e.User.ID
		}

		if strings.TrimSpace(e.Patch) != "" {
			changes, ok := patchChanges(e.Patch)
			if ok {
				entry.Changes = changes
			} else {
				entry.Note = "the patch cannot be read: it is masked whole"
			}
		}

		out = append(out, entry)
	}

	return out
}

// patchChanges decodes a JSON patch string into its changes.
func patchChanges(patch string) ([]auditChange, bool) {
	var ops []map[string]json.RawMessage
	if json.Unmarshal([]byte(patch), &ops) != nil {
		return nil, false
	}

	out := make([]auditChange, 0, len(ops))

	for _, op := range ops {
		c := auditChange{Op: rawString(op["op"]), Path: rawString(op["path"]), From: rawString(op["from"])}
		if v, ok := op["value"]; ok {
			c.Value = v
		}

		out = append(out, c)
	}

	return out, true
}

func rawString(r json.RawMessage) string {
	var s string
	if json.Unmarshal(r, &s) != nil {
		return ""
	}

	return s
}

// printAuditDiff prints the --diff form: a document for -o json|yaml, else
// one block per entry.
func printAuditDiff(f *factory.Factory, p *printer.Printer, items []json.RawMessage) error {
	entries := auditDiff(items)

	if f.OutputFormat != printer.FormatTable {
		data, err := json.Marshal(map[string]any{"data": entries})
		if err != nil {
			return err
		}

		var doc any

		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()

		if err := dec.Decode(&doc); err != nil {
			return err
		}

		return p.PrintDetail(redact.Value(doc))
	}

	var b strings.Builder

	for i, e := range entries {
		if i > 0 {
			b.WriteString("\n")
		}

		fmt.Fprintf(&b, "%s  %s  by %s  (%s)\n", clean(e.Time), clean(e.Event), clean(e.User), clean(e.ID))

		if e.Note != "" {
			fmt.Fprintf(&b, "  (%s)\n", e.Note)
		}

		if len(e.Changes) == 0 && e.Note == "" {
			b.WriteString("  (no field change recorded)\n")
		}

		for _, c := range e.Changes {
			b.WriteString("  " + changeLine(c) + "\n")
		}
	}

	_, err := f.IOStreams.Out.Write([]byte(b.String()))

	return err
}

// changeLine renders a change as "path: old → new" text.
func changeLine(c auditChange) string {
	path := clean(c.Path)

	switch c.Op {
	case "remove":
		return fmt.Sprintf("%s: (%s) → removed", path, notRecorded)
	case "copy", "move":
		return fmt.Sprintf("%s: (%s) → %s of %s", path, notRecorded, c.Op, clean(c.From))
	case "add":
		return fmt.Sprintf("%s: (added) → %s", path, shownValue(c))
	case "test":
		return fmt.Sprintf("%s: test %s", path, shownValue(c))
	default:
		return fmt.Sprintf("%s: (%s) → %s", path, notRecorded, shownValue(c))
	}
}

// shownValue is the new value of a change, redacted as an RFC 6902
// operation (a secret path masks it), compact and cut for a text line.
func shownValue(c auditChange) string {
	var v any

	if len(c.Value) == 0 || json.Unmarshal(c.Value, &v) != nil {
		return "-"
	}

	red, _ := redact.Value(map[string]any{"op": c.Op, "path": c.Path, "value": v}).(map[string]any)

	enc, err := json.Marshal(red["value"])
	if err != nil {
		return redact.Mask
	}

	s := clean(string(enc))
	if r := []rune(s); len(r) > maxDiffValue {
		s = string(r[:maxDiffValue]) + "…"
	}

	return s
}

func clean(s string) string {
	return redact.Sanitize(s)
}
