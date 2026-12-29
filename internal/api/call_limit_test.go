// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/nc1107/slim-m-relay/internal/push"
)

// sendTimes sends one batch holding the same message n times and returns each status.
func sendTimes(t *testing.T, srv *Server, key, platform, token, kind string, n int) []push.Status {
	t.Helper()
	msg := fmt.Sprintf(`{"platform":%q,"token":%q,"kind":%q,"payload":"c"}`, platform, token, kind)
	body := `{"messages":[` + strings.TrimSuffix(strings.Repeat(msg+",", n), ",") + `]}`
	rr := do(srv.Router(), http.MethodPost, "/v1/send", body, key)
	if rr.Code != http.StatusOK {
		t.Fatalf("send = %d: %s", rr.Code, rr.Body)
	}
	var statuses []push.Status
	for _, r := range decodeResults(t, rr) {
		statuses = append(statuses, r.Status)
	}
	return statuses
}

func count(statuses []push.Status, want push.Status) int {
	n := 0
	for _, s := range statuses {
		if s == want {
			n++
		}
	}
	return n
}

func TestOnePhoneHasOneCallBudgetAcrossKeys(t *testing.T) {
	srv, _, _, store := newTestServer(t, defaultCfg())
	first, _ := store.Issue(context.Background(), "", 0)
	second, _ := store.Issue(context.Background(), "", 0)

	got := sendTimes(t, srv, first, "ios", "abcdef", "call", 7)
	if count(got, push.StatusDelivered) != 5 || count(got, push.StatusRetry) != 2 {
		t.Errorf("first key = %v, want 5 delivered and 2 retry", got)
	}
	if got := sendTimes(t, srv, second, "ios", "ABCDEF", "call", 1); got[0] != push.StatusRetry {
		t.Errorf("second key, same phone = %v, want retry", got)
	}
	if got := sendTimes(t, srv, second, "ios", "012345", "call", 1); got[0] != push.StatusDelivered {
		t.Errorf("another phone = %v, want delivered", got)
	}
	if got := sendTimes(t, srv, second, "ios", "abcdef", "message", 1); got[0] != push.StatusDelivered {
		t.Errorf("a message to the limited phone = %v, want delivered", got)
	}
	if got := sendTimes(t, srv, second, "android", "abcdef", "call", 1); got[0] != push.StatusDelivered {
		t.Errorf("same text on the other platform = %v, want delivered", got)
	}
}

func TestAPhoneRefusalDoesNotSpendTheKeysCallBudget(t *testing.T) {
	cfg := defaultCfg()
	cfg.CallSendPerMinute, cfg.CallSendBurst = 1, 6
	srv, _, _, store := newTestServer(t, cfg)
	key, _ := store.Issue(context.Background(), "", 0)

	if got := sendTimes(t, srv, key, "android", "rung", "call", 20); count(got, push.StatusDelivered) != 5 {
		t.Fatalf("one phone = %v, want 5 delivered", got)
	}
	if got := sendTimes(t, srv, key, "android", "other", "call", 1); got[0] != push.StatusDelivered {
		t.Errorf("the key's sixth call = %v, want delivered", got)
	}
}

func TestAKeyThatMayNotDeliverDoesNotSpendThePhonesCalls(t *testing.T) {
	cfg := defaultCfg()
	cfg.MaxKeysPerToken = 1
	srv, _, _, store := newTestServer(t, cfg)
	owner, _ := store.Issue(context.Background(), "", 0)
	stranger, _ := store.Issue(context.Background(), "", 0)
	sendTimes(t, srv, owner, "android", "bound", "message", 1)

	for range 3 {
		if got := sendTimes(t, srv, stranger, "android", "bound", "call", 5); count(got, push.StatusForbidden) != 5 {
			t.Fatalf("stranger = %v, want forbidden", got)
		}
	}
	if got := sendTimes(t, srv, owner, "android", "bound", "call", 5); count(got, push.StatusDelivered) != 5 {
		t.Errorf("owner after the stranger = %v, want 5 delivered", got)
	}
}
