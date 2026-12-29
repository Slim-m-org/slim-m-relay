// SPDX-License-Identifier: Apache-2.0

package api

import (
	"crypto/sha256"
	"strconv"

	"github.com/nc1107/slim-m-relay/internal/push"
)

// One phone's ring budget, shared by every key, so a higher per-key budget cannot ring it over and over.
const (
	callPhonePerMinute = 3
	callPhoneBurst     = 5
)

// phoneKey is hashed so a bucket stays small and holds no raw device token.
func phoneKey(platform push.Platform, token string) string {
	sum := sha256.Sum256([]byte(string(platform) + "\x00" + token))
	return string(sum[:])
}

// allowCall charges the key's call budget and then the phone's, and charges neither on a refusal.
func (s *Server) allowCall(keyID int64, platform push.Platform, token string) bool {
	id := strconv.FormatInt(keyID, 10)
	if !s.callLim.Allow(id) {
		return false
	}
	if !s.phoneLim.Allow(phoneKey(platform, token)) {
		s.callLim.Return(id)
		return false
	}
	return true
}
