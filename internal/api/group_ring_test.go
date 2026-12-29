// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nc1107/slim-m-relay/internal/config"
	"github.com/nc1107/slim-m-relay/internal/push"
)

// ringOnePerson sends as slim-m's push/dispatch.rs does: one request per callee with all of
// that person's phones, then the ones answered retry again after 250 ms and after 500 ms.
func ringOnePerson(h http.Handler, key string, tokens []string, kind string) error {
	for attempt := 0; ; attempt++ {
		msgs := make([]string, len(tokens))
		for i, token := range tokens {
			msgs[i] = fmt.Sprintf(`{"platform":"android","token":%q,"kind":%q,"payload":"c"}`, token, kind)
		}
		rr := do(h, http.MethodPost, "/v1/send", `{"messages":[`+strings.Join(msgs, ",")+`]}`, key)
		if rr.Code != http.StatusOK {
			return fmt.Errorf("send = %d: %s", rr.Code, rr.Body)
		}
		var resp sendResp
		if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
			return err
		}
		tokens = nil
		for _, r := range resp.Results {
			if r.Status == push.StatusRetry {
				tokens = append(tokens, r.Token)
			}
		}
		if len(tokens) == 0 || attempt == 2 {
			return nil
		}
		time.Sleep(250 * time.Millisecond << attempt)
	}
}

// ringPhones rings every person at once under the shipped defaults and counts the phones reached.
func ringPhones(t *testing.T, people, phonesEach int, kind string) int {
	t.Helper()
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	srv, _, android, store := newTestServer(t, cfg)
	key, err := store.Issue(context.Background(), "", 0)
	if err != nil {
		t.Fatal(err)
	}
	errs := make(chan error, people)
	var wg sync.WaitGroup
	for p := range people {
		tokens := make([]string, phonesEach)
		for d := range tokens {
			tokens[d] = fmt.Sprintf("person%02d-phone%d-%s", p, d, strings.Repeat("x", 140))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- ringOnePerson(srv.Router(), key, tokens, kind)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	return len(android.got)
}

func TestAGroupRingReachesEveryPhoneUnderTheDefaultLimits(t *testing.T) {
	for _, c := range []struct {
		name               string
		people, phonesEach int
		kind               string
	}{
		{"control: five phones", 5, 1, "call"},
		{"control: thirty phones, an ordinary message", 10, 3, "message"},
		{"a full group, one phone each", 9, 1, "call"},
		{"ten phones", 5, 2, "call"},
		{"a full group, three devices each", 9, 3, "call"},
		{"thirty phones", 10, 3, "call"},
	} {
		t.Run(c.name, func(t *testing.T) {
			want := c.people * c.phonesEach
			if got := ringPhones(t, c.people, c.phonesEach, c.kind); got != want {
				t.Errorf("%d of %d phones were reached", got, want)
			}
		})
	}
}
