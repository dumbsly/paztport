// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package services holds the tests that run the demo's four services together: webhook, ci, approval and
// deployer, each in its own package under internal, started by cmd/service. The tests are the demo's scenes
// on the HTTP side: what an honest push and an honest approval lead to, and what each attempt to reach
// production another way is refused with.
package services
