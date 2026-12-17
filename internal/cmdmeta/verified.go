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

// Code generated from the PASS rows of the verify per-leaf verification
// table (three write and three readonly live runs). DO NOT EDIT by hand:
// regenerate from the next verification round.

package cmdmeta

// verifiedOn is where each leaf was proved live (the server version, or
// VerifiedScratch). A leaf's own KeyVerifiedOn annotation wins; a leaf not
// listed has no verified-on value.
var verifiedOn = map[string]string{
	"ai capabilities": "4.14.3",
	"ai version":      "4.14.3",
}
