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
	"bytes"
	"testing"

	"gravitee.io/gctl/internal/factory"
)

// isolate points HOME at an empty dir and clears every GCTL_* variable, so no
// real context or credential can leak into a test.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())

	for _, k := range []string{"GCTL_APIM_URL", "GCTL_APIM_TOKEN", "GCTL_AM_URL", "GCTL_AM_TOKEN", "GCTL_ORG", "GCTL_ENV", "GCTL_OUTPUT", "GCTL_PROTECTED", "GCTL_AGENT"} {
		t.Setenv(k, "")
	}
}

type result struct {
	stdout string
	stderr string
	code   int
}

func runArgs(t *testing.T, ro bool, args ...string) result { //nolint:unparam // the gctl-ro callers arrive with the contract tests
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd, f := newRootCmd("test")
	if ro {
		cmd, f = newRootCmdRO("test")
	}

	f.IOStreams = factory.IOStreams{Out: &stdout, Err: &stderr, In: &bytes.Buffer{}}
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)

	code := run(cmd, f, args)

	return result{stdout: stdout.String(), stderr: stderr.String(), code: code}
}
