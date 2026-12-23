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
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"gravitee.io/gctl/internal/aicmd"
	"gravitee.io/gctl/internal/cmdmeta"
	"gravitee.io/gctl/internal/factory"
)

const defaultSearchLimit = 15

// briefCommand is one entry of `commands --brief --json`. Usage and
// Required say how to call it, so a search needs no --help after it.
type briefCommand struct {
	Required []string `json:"required"`
	Path     string   `json:"path"`
	Tier     string   `json:"tier"`
	DryRun   string   `json:"dryRun"`
	Args     string   `json:"args"`
	Short    string   `json:"short"`
	Usage    string   `json:"usage"`
}

func briefOf(infos []cmdmeta.CommandInfo, usage map[string]string) []briefCommand {
	out := make([]briefCommand, 0, len(infos))
	for _, i := range infos {
		out = append(out, briefCommand{
			Path: i.Path, Tier: i.Tier, DryRun: i.DryRun, Args: i.Args, Short: i.Short,
			Usage: usage[i.Path], Required: requiredFlags(i),
		})
	}

	return out
}

// usageLines maps each leaf's path to its usage line without the binary
// name ("apim api audit <apiId> [flags]").
func usageLines(root *cobra.Command) map[string]string {
	out := map[string]string{}

	for _, c := range cmdmeta.Leaves(root) {
		out[cmdmeta.RelPath(c)] = strings.TrimPrefix(c.UseLine(), root.Name()+" ")
	}

	return out
}

// requiredFlags names the command's own required flags.
func requiredFlags(i cmdmeta.CommandInfo) []string {
	out := []string{}

	for _, fl := range i.Flags {
		if isRequired(fl) {
			out = append(out, fl.Name)
		}
	}

	return out
}

// requiredUsageRE is a flag description that says the flag is always
// required ("(required)", "(required; …"), not "(required with --x)".
var requiredUsageRE = regexp.MustCompile(`\(required[);]`)

// isRequired reports whether a command's own flag is required: marked so
// for cobra, or checked by the command and said in its description.
func isRequired(fl cmdmeta.FlagInfo) bool {
	return !fl.Inherited && (fl.Required || requiredUsageRE.MatchString(fl.Usage))
}

// printMatches is the text form of a keyword search: each match with its
// tier, whether gctl-ro has it, its description, its usage line and its
// required flags.
func printMatches(w io.Writer, infos []cmdmeta.CommandInfo, usage map[string]string) {
	for n, i := range infos {
		if n > 0 {
			fmt.Fprintln(w)
		}

		ro := "no"
		if i.AvailableInReadOnly {
			ro = "yes"
		}

		fmt.Fprintf(w, "%s  [%s, gctl-ro: %s]  %s\n", aicmd.Cell(i.Path), aicmd.Cell(i.Tier), ro, aicmd.Cell(i.Short))
		fmt.Fprintf(w, "  Usage: %s\n", aicmd.Cell(usage[i.Path]))

		var req []string

		for _, fl := range i.Flags {
			if isRequired(fl) {
				req = append(req, "--"+fl.Name+" <"+fl.Type+">")
			}
		}

		if len(req) > 0 {
			fmt.Fprintf(w, "  Required: %s\n", aicmd.Cell(strings.Join(req, " ")))
		}
	}
}

// searchText is what a keyword is matched against, by weight: the path and
// the aliases on it, the short description, the flag names, and the long
// description with the examples.
type searchText struct {
	path, short, flags, long string
}

func searchTexts(root *cobra.Command) map[string]searchText {
	out := map[string]searchText{}

	for _, c := range cmdmeta.Leaves(root) {
		var path []string

		for p := c; p != nil && p.HasParent(); p = p.Parent() {
			path = append(path, p.Name()+" "+strings.Join(p.Aliases, " "))
		}

		var flags []string

		c.Flags().VisitAll(func(fl *pflag.Flag) { flags = append(flags, fl.Name) })

		out[cmdmeta.RelPath(c)] = searchText{
			path:  strings.ToLower(strings.Join(path, " ")),
			short: strings.ToLower(c.Short),
			flags: strings.ToLower(strings.Join(flags, " ")),
			long:  strings.ToLower(c.Long + " " + c.Example),
		}
	}

	return out
}

// score is 0 when a keyword matches nowhere (all) or no keyword matches
// (any), else the weighted sum of the matches.
func (t searchText) score(words []string, all bool) int {
	total, hits := 0, 0

	for _, w := range words {
		s := 0

		switch {
		case strings.Contains(t.path, w):
			s = 8
		case strings.Contains(t.short, w):
			s = 4
		case strings.Contains(t.flags, w):
			s = 2
		case strings.Contains(t.long, w):
			s = 1
		}

		if s == 0 && all {
			return 0
		}

		if s > 0 {
			hits++
		}

		total += s
	}

	if hits == 0 {
		return 0
	}

	return total
}

// searchCommands keeps the commands that match the keywords, best first.
// With no keywords the list is unchanged.
func searchCommands(f *factory.Factory, root *cobra.Command, infos []cmdmeta.CommandInfo, opts *commandsOpts) []cmdmeta.CommandInfo {
	words := make([]string, 0, len(opts.keywords))

	for _, k := range opts.keywords {
		for _, w := range strings.Fields(strings.ToLower(k)) {
			words = append(words, strings.TrimSuffix(w, "s"))
		}
	}

	if len(words) == 0 {
		return infos
	}

	texts := searchTexts(root)

	type hit struct {
		info  cmdmeta.CommandInfo
		score int
	}

	var hits []hit

	for _, all := range []bool{true, false} {
		for _, i := range infos {
			if i.Path == "commands" {
				continue
			}

			if s := texts[i.Path].score(words, all); s > 0 {
				hits = append(hits, hit{i, s})
			}
		}

		if len(hits) > 0 {
			break
		}
	}

	sort.SliceStable(hits, func(a, b int) bool { return hits[a].score > hits[b].score })

	out := make([]cmdmeta.CommandInfo, 0, len(hits))
	for _, h := range hits {
		out = append(out, h.info)
	}

	if opts.limit > 0 && len(out) > opts.limit {
		fmt.Fprintf(f.IOStreams.Err, "%d more matches; add a keyword or --limit 0\n", len(out)-opts.limit)
		out = out[:opts.limit]
	}

	return out
}
