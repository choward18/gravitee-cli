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
	"strings"

	"github.com/spf13/cobra"

	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/fileref"
)

// keyFileRefs marks a leaf whose -f body resolves @file: references.
const keyFileRefs = "gctl.io/file-refs"

// fileRefSkip are the writes whose -f is not a JSON or YAML request body:
// a PEM certificate, an agent card kept verbatim, schema text, or a file
// the command writes.
var fileRefSkip = map[string]bool{
	"ai authz schema base set":       true,
	"ai edge daemon-auth cert enrol": true,
	"ai subscription key reveal":     true,
	"ai subscription key rotate":     true,
	"ai agent card set":              true,
}

// fileRefReads are the reads whose -f is a request body.
var fileRefReads = map[string]bool{
	"ai observe analytics query": true,
	"ai observe filter resolve":  true,
	"ai authz check":             true,
	"ai authz policy validate":   true,
	"ai authz schema impact":     true,
	"ai edge config validate":    true,
}

// documentFileRefs adds the shared @file: sentence to the help of every
// leaf whose -f body goes through a reader that resolves it
// (internal/fileref), and marks it for the short help.
func documentFileRefs(root *cobra.Command) {
	for _, c := range cmdmeta.Leaves(root) {
		fl := c.Flags().Lookup("file")
		if fl == nil || fl.Shorthand != "f" {
			continue
		}

		path := cmdmeta.RelPath(c)
		if fileRefSkip[path] || (tierOf(c) == cmdmeta.TierRead && !fileRefReads[path]) {
			continue
		}

		long := c.Long
		if long == "" {
			long = c.Short
		}

		c.Long = strings.TrimRight(long, "\n") + "\n\n" + fileref.HelpSentence

		if c.Annotations == nil {
			c.Annotations = map[string]string{}
		}

		c.Annotations[keyFileRefs] = "true"
	}
}
