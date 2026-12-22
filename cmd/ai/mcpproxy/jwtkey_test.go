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

package mcpproxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gravitee.io/gctl/internal/aicmd"
	"gravitee.io/gctl/internal/clierr"
	"gravitee.io/gctl/internal/mcpcli/mcpclitest"
	"gravitee.io/gctl/internal/redact"
)

const pemKey = "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAcanaryPublicKey0001\n-----END PUBLIC KEY-----"

// storedJWTPlan is plan pl1 as stored with this security configuration.
func storedJWTPlan(t *testing.T, conf map[string]any) string {
	t.Helper()

	b, err := json.Marshal(map[string]any{"id": "pl1", "name": "Default", "status": "PUBLISHED",
		"security": map[string]any{"type": "JWT", "configuration": conf}})
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

// --jwt-key-file builds the GIVEN_KEY configuration (the key without its
// trailing newline, HMAC_HS256 by default) and the plan repair still sets
// the userClaim the AIM create drops. The key is in no output: not in the
// plan, not in the result.
func TestCreateWithAJWTKeyFile(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)
	t.Cleanup(redact.ResetKnown)

	key := writeFile(t, "hmac.key", hmacKey+"\n")
	argv := args("--plan-security", "jwt", "--jwt-key-file", key, "--jwt-user-claim", "sub")

	dropped := storedJWTPlan(t, map[string]any{"signature": "HMAC_HS256", "publicKeyResolver": "GIVEN_KEY", "resolverParameter": hmacKey})
	full := storedJWTPlan(t, map[string]any{"signature": "HMAC_HS256", "publicKeyResolver": "GIVEN_KEY", "resolverParameter": hmacKey,
		"userClaim": "sub"})

	dry := jwtCreateServer([]string{`{"data":[]}`}).Factory("json")
	if err := dry.Run(NewMCPProxyCmd, append(argv, "--dry-run")...); err != nil {
		t.Fatal(err)
	}

	noSecret(t, dry)

	if !strings.Contains(dry.Out.String(), "shared HMAC key read from") || !strings.Contains(dry.Out.String(), `"tier": "write"`) {
		t.Fatalf("plan %s", dry.Out.String())
	}

	s := jwtCreateServer([]string{`{"data":[` + dropped + `]}`}, dropped, full)
	e := s.Factory("json")

	if err := e.Run(NewMCPProxyCmd, argv...); err != nil {
		t.Fatal(err)
	}

	noSecret(t, e)

	pl, _ := s.Body(t, "POST", aimP+"/mcp-proxies")["plans"].([]any)
	conf := map[string]any{}

	if len(pl) == 1 {
		p, _ := pl[0].(map[string]any)
		sec, _ := p["security"].(map[string]any)
		conf, _ = sec["configuration"].(map[string]any)
	}

	if conf["resolverParameter"] != hmacKey || conf["signature"] != "HMAC_HS256" || conf["publicKeyResolver"] != "GIVEN_KEY" || conf["userClaim"] != "sub" {
		t.Fatalf("plan configuration sent %v", fmtAny(redact.ScrubKnownString(fmtAny(conf))))
	}

	if a := mcpclitest.Action(t, e); a["planRepairedVia"] != "management-v2" || !strings.Contains(fmtAny(a["planRepaired"]), "userClaim") {
		t.Fatalf("action %v", a)
	}
}

// A PEM public key defaults to RSA_RS256.
func TestCreateWithAPEMKeyFileDefaultsToRS256(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)

	stored := storedJWTPlan(t, map[string]any{"signature": "RSA_RS256", "publicKeyResolver": "GIVEN_KEY", "resolverParameter": pemKey})
	s := jwtCreateServer([]string{`{"data":[` + stored + `]}`}, stored)

	if err := s.Factory("json").Run(NewMCPProxyCmd, args("--plan-security", "jwt", "--jwt-key-file", writeFile(t, "pub.pem", pemKey+"\n"))...); err != nil {
		t.Fatal(err)
	}

	if b := fmtAny(s.Body(t, "POST", aimP+"/mcp-proxies")); !strings.Contains(b, `"signature":"RSA_RS256"`) {
		t.Fatalf("create body %s", b)
	}
}

// --jwt-key-file and --plan-config-file are mutually exclusive, and every
// file or flag the key cannot come from is exit 2 with no call; no message
// quotes the key.
func TestJWTKeyFileRefusals(t *testing.T) {
	t.Cleanup(aicmd.ResetSecrets)
	t.Cleanup(redact.ResetKnown)

	dir := t.TempDir()
	key := writeFile(t, "hmac.key", hmacKey)

	link := filepath.Join(dir, "link.key")
	if err := os.Symlink(key, link); err != nil {
		t.Fatal(err)
	}

	big := writeFile(t, "big.key", strings.Repeat("k", 64<<10+1))
	jwt := []string{"--plan-security", "jwt"}

	for name, extra := range map[string][]string{
		"with --plan-config-file": append(jwt, "--jwt-key-file", key, "--plan-config-file", writeFile(t, "c.json", jwtConf)),
		"not a jwt plan":          {"--jwt-key-file", key},
		"oauth2 plan":             {"--plan-security", "oauth2", "--jwt-key-file", key},
		"symbolic link":           append(jwt, "--jwt-key-file", link),
		"over 64 KiB":             append(jwt, "--jwt-key-file", big),
		"empty":                   append(jwt, "--jwt-key-file", writeFile(t, "e.key", "\n")),
		"missing":                 append(jwt, "--jwt-key-file", filepath.Join(dir, "none")),
		"short HMAC key":          append(jwt, "--jwt-key-file", writeFile(t, "s.key", "short-but-not-enough")),
		"RSA with a shared key":   append(jwt, "--jwt-key-file", key, "--jwt-signature", "RSA_RS256"),
		"HMAC with a PEM key":     append(jwt, "--jwt-key-file", writeFile(t, "p.pem", pemKey), "--jwt-signature", "HMAC_HS512"),
		"a private key":           append(jwt, "--jwt-key-file", writeFile(t, "k.pem", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----")),
		"unknown signature":       append(jwt, "--jwt-key-file", key, "--jwt-signature", "ES256"),
		"signature without a key": append(jwt, "--plan-config-file", writeFile(t, "c2.json", jwtConf), "--jwt-signature", "HMAC_HS256"),
		"claim without a key":     append(jwt, "--plan-config-file", writeFile(t, "c3.json", jwtConf), "--jwt-user-claim", "sub"),
	} {
		s := createServer(true)
		e := s.Factory("json")

		err := e.Run(NewMCPProxyCmd, args(extra...)...)
		if ce := clierr.Classify(err); ce.ExitCode() != 2 || len(writes(s)) != 0 || strings.Contains(ce.Message+ce.Hint, hmacKey) {
			t.Errorf("%s: %v, mutating %v", name, err, writes(s))
		}

		noSecret(t, e)
	}

	s := createServer(true)
	if code := mcpclitest.Code(s.Factory("json").Run(NewMCPProxyCmd, "create", "-f", writeFile(t, "p.json", `{}`),
		"--jwt-key-file", key)); code != 2 || len(s.Calls()) != 0 {
		t.Fatalf("-f with --jwt-key-file: exit %d", code)
	}
}
