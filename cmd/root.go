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
	"os"

	"github.com/spf13/cobra"

	amcmd "gravitee.io/gctl/cmd/am"
	apimcmd "gravitee.io/gctl/cmd/apim"
	contextcmd "gravitee.io/gctl/cmd/context"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/factory"
	"gravitee.io/gctl/internal/printer"
)

// debugHelp is deliberately explicit so nobody "fixes" --debug to print
// bodies.
const debugHelp = "Show HTTP methods, paths and status codes (never bodies)"

// NewRootCmd creates the root gctl command.
func NewRootCmd(version string) *cobra.Command {
	cmd, _ := newRootCmd(version)

	return cmd
}

func newRootCmd(version string) (*cobra.Command, *factory.Factory) {
	f := &factory.Factory{
		IOStreams: factory.DefaultIOStreams(),
		Version:   version,
	}

	cmd := &cobra.Command{
		Use:           "gctl",
		Short:         "gctl - Gravitee CLI",
		Long:          "gctl is a command-line interface for the Gravitee platform.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	cmd.PersistentFlags().StringVar(&f.Overrides.Context, "context", "", "Override context")
	cmd.PersistentFlags().StringVar(&f.Overrides.Org, "org", "", "Override organization ID")
	cmd.PersistentFlags().StringVar(&f.Overrides.EnvID, "env", "", "Override environment ID")
	cmd.PersistentFlags().BoolVar(&f.Debug, "debug", false, debugHelp)

	cmd.AddCommand(newLoginCmd(f))
	cmd.AddCommand(contextcmd.NewContextCmd(f))
	cmd.AddCommand(newCompletionCmd())
	cmd.AddCommand(newVersionCmd(f, version))

	cmd.AddCommand(apimcmd.NewAPIMCmd(f))
	cmd.AddCommand(amcmd.NewAMCmd(f))

	return cmd, f
}

// NewRootCmdRO creates the root gctl-ro command with read-only subcommands only.
func NewRootCmdRO(version string) *cobra.Command {
	cmd, _ := newRootCmdRO(version)

	return cmd
}

func newRootCmdRO(version string) (*cobra.Command, *factory.Factory) {
	f := &factory.Factory{
		IOStreams: factory.DefaultIOStreams(),
		Version:   version,
		ReadOnly:  true,
	}
	// gctl-ro redacts everything it prints, for every product.
	f.IOStreams.Out, f.IOStreams.Err = printer.NewROWriter(f.IOStreams.Out), printer.NewROWriter(f.IOStreams.Err)

	cmd := &cobra.Command{
		Use:           "gctl-ro",
		Short:         "gctl-ro - Gravitee CLI (read-only)",
		Long:          "gctl-ro is a read-only command-line interface for the Gravitee platform. Only commands that do not modify state are available.",
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	// cobra's own error stream is redacted too.
	cmd.SetErr(f.IOStreams.Err)

	cmd.PersistentFlags().StringVar(&f.Overrides.Context, "context", "", "Override context")
	cmd.PersistentFlags().StringVar(&f.Overrides.Org, "org", "", "Override organization ID")
	cmd.PersistentFlags().StringVar(&f.Overrides.EnvID, "env", "", "Override environment ID")
	cmd.PersistentFlags().BoolVar(&f.Debug, "debug", false, debugHelp)

	cmd.AddCommand(newLoginCmd(f))
	cmd.AddCommand(contextcmd.NewContextCmdRO(f))
	cmd.AddCommand(newCompletionCmd())
	cmd.AddCommand(newVersionCmd(f, version))

	cmd.AddCommand(apimcmd.NewAPIMCmdRO(f))
	cmd.AddCommand(amcmd.NewAMCmdRO(f))

	return cmd, f
}

// Execute runs the root command.
func Execute(version string) int {
	cmd, f := newRootCmd(version)

	return run(cmd, f, os.Args[1:])
}

// ExecuteRO runs the read-only root command.
func ExecuteRO(version string) int {
	cmd, f := newRootCmdRO(version)

	return run(cmd, f, os.Args[1:])
}

// run executes the tree and prints an error as "Error: …" with exit 1, plus
// a hint when the server refused the token or the URL looks like it lacks
// (or has too much of) a path prefix.
func run(cmd *cobra.Command, f *factory.Factory, args []string) int {
	cmd.SetArgs(args)

	_, err := cmd.ExecuteC()
	noteAuthOutcome(f, err)

	if err == nil {
		return 0
	}

	errOut := cmd.ErrOrStderr()
	if f.ReadOnly {
		// gctl-ro: the error line carries server bodies, so it goes through
		// the redacting stream.
		errOut = f.IOStreams.Err
	}

	// A classified error (a usage error of login, for one) keeps its exit
	// code and hint.
	if _, ok := clierr.As(err); ok {
		ce := clierr.Classify(withPrefixHint(f, withAuthHint(f, err)))
		_ = clierr.Render(errOut, ce, "table")

		return ce.ExitCode()
	}

	fmt.Fprintln(errOut, "Error:", err)

	if authRefused(err) {
		if hint := authHint(f); hint != "" {
			fmt.Fprintln(errOut, "Hint:", hint)
		}
	}

	if hint := prefixHint(f, err); hint != "" {
		fmt.Fprintln(errOut, "Hint:", hint)
	}

	return 1
}
