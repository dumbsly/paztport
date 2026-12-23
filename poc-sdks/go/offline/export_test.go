// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package offline

// Spent reports whether the record set has spent the nonce key key. It is for this package's tests, which hold
// a vector case to its keySpent: the package's users learn of a spent key as REPLAY.
func (rs *RecordSet) Spent(key string) bool {
	return rs.spent[key]
}
