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

package esm_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/cmd/ai/observe/leaf/leaftest"
	"gravitee.io/gctl/internal/fileref"
)

// An ai write reads its -f body from stdin with an @file: value: the plan
// and the result never show the value (the server echoes it back), and the
// request carries it.
func TestConnectionCreateFileRef(t *testing.T) {
	const secret = "sasl-password-0123456789"

	fileref.Reset()
	t.Cleanup(fileref.Reset)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sasl.txt"), []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Chdir(dir)

	p := "sasl.txt"

	body := strings.Replace(saslFile, `"username":"svc"`, `"username":"svc","password":"@file:`+p+`"`, 1)
	stored := `{"id":"c1","name":"dr-conn","crossId":"dr-conn","target":{"type":"DIRECT_BROKER","bootstrapServers":"broker.example.com:9092"},` +
		`"security":{"protocol":"SASL_PLAINTEXT","sasl":{"mechanism":{"type":"PLAIN","username":"svc"}}},"groups":[]}`
	echo := strings.Replace(stored, `"username":"svc"`, `"username":"svc","note":"`+secret+`"`, 1)

	routes := func() *leaftest.Server {
		return leaftest.New(leaftest.R("GET", `connections\?`, emptyList), leaftest.R("POST", "connections$", echo),
			leaftest.R("GET", "connections/c1$", stored))
	}

	s := routes()
	tok, plan := leaftest.Token(t, s, body, "esm", "connection", "create", "-f", "-")

	if raw, _ := json.Marshal(plan); strings.Contains(string(raw), secret) || len(s.Mutating()) != 0 {
		t.Fatalf("plan %s, mutating %v", raw, s.Mutating())
	}

	s = routes()

	r := leaftest.Run(t, s, body, false, "esm", "connection", "create", "-f", "-", "--confirm", tok, "-o", "json")
	if r.Err != nil {
		t.Fatalf("%v %s", r.Err, r.Stderr)
	}

	if strings.Contains(r.Stdout+r.Stderr, secret) {
		t.Fatalf("the value was printed:\n%s\n%s", r.Stdout, r.Stderr)
	}

	sent, _ := json.Marshal(s.Bodies)
	if !strings.Contains(string(sent), `"password":"`+secret+`"`) {
		t.Fatalf("sent %s", sent)
	}
}
