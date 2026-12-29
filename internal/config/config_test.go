// SPDX-License-Identifier: Apache-2.0

package config

import (
	"strings"
	"testing"
	"time"
)

func TestLoadDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("Load with an empty environment: %v", err)
	}
	if c.Port != 8090 || c.DBPath != "/data/relay.db" {
		t.Errorf("port/db = %d %q, want 8090 /data/relay.db", c.Port, c.DBPath)
	}
	if c.TrustProxyHops != 1 || c.MaxKeysPerToken != 8 || c.BindingIdleDays != 14 {
		t.Errorf("defaults hops=%d keysPerToken=%d idleDays=%d, want 1, 8, 14", c.TrustProxyHops, c.MaxKeysPerToken, c.BindingIdleDays)
	}
	if c.TrustProxy {
		t.Error("TrustProxy must default to false: trusting X-Forwarded-For without a proxy makes IP limits spoofable")
	}
	if c.AdminToken != "" {
		t.Errorf("AdminToken = %q, want empty (admin disabled)", c.AdminToken)
	}
	if !c.APNsProduction {
		t.Error("APNsProduction must default to true")
	}
	if c.TokenRetentionDays != 90 || c.MaxTokensPerKey != 20000 || c.MaxRegistrations != 10000 {
		t.Errorf("retention/tokens/registrations = %d %d %d, want 90 20000 10000", c.TokenRetentionDays, c.MaxTokensPerKey, c.MaxRegistrations)
	}
	if c.RegisterPerHour != 5 || c.RegisterBurst != 3 || c.SendPerMinute != 120 || c.SendBurst != 60 {
		t.Errorf("limits = %d %d %d %d, want 5 3 120 60", c.RegisterPerHour, c.RegisterBurst, c.SendPerMinute, c.SendBurst)
	}
	if c.CallSendPerMinute != 60 || c.CallSendBurst != 60 || c.MaxMessages != 500 || c.SendConcurrency != 8 || c.SendTimeoutSeconds != 8 {
		t.Errorf("call/message limits = %+v", c)
	}
	if c.SendAdmitPerMinute != 600 || c.SendAdmitBurst != 120 {
		t.Errorf("admit = %d %d, want 600 120", c.SendAdmitPerMinute, c.SendAdmitBurst)
	}
}

func TestLoadReadsOverrides(t *testing.T) {
	t.Setenv("RELAY_PORT", "9000")
	t.Setenv("RELAY_ADMIN_TOKEN", "secret")
	t.Setenv("RELAY_TRUST_PROXY", "true")
	t.Setenv("RELAY_APNS_PRODUCTION", "0")
	t.Setenv("RELAY_TOKEN_RETENTION_DAYS", "0")
	t.Setenv("RELAY_FCM_CREDENTIALS_FILE", "/run/fcm.json")
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.Port != 9000 || c.AdminToken != "secret" || !c.TrustProxy || c.APNsProduction || c.TokenRetentionDays != 0 || c.FCMCredentialsFile != "/run/fcm.json" {
		t.Errorf("overrides not applied: %+v", c)
	}
}

func TestLoadRejectsAMalformedValue(t *testing.T) {
	cases := []struct{ name, value string }{
		{"RELAY_TRUST_PROXY", "yes"},
		{"RELAY_APNS_PRODUCTION", "prod"},
		{"RELAY_SEND_PER_MINUTE", "12O"},
		{"RELAY_PORT", "http"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			_, err := Load()
			if err == nil {
				t.Fatalf("%s=%q loaded without an error", tc.name, tc.value)
			}
			if !strings.Contains(err.Error(), tc.name) || !strings.Contains(err.Error(), tc.value) {
				t.Errorf("error %q must name the variable and the value", err)
			}
		})
	}
}

func TestValidateAcceptsTheDefaults(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults failed validation: %v", err)
	}
}

func TestValidateRejectsNumbersThatBreakTheRelayNamingTheVariable(t *testing.T) {
	cases := []struct{ name, value string }{
		{"RELAY_MAX_MESSAGES", "0"},
		{"RELAY_SEND_BURST", "0"},
		{"RELAY_REGISTER_BURST", "0"},
		{"RELAY_SEND_ADMIT_BURST", "-1"},
		{"RELAY_CALL_SEND_BURST", "0"},
		{"RELAY_REGISTER_PER_HOUR", "0"},
		{"RELAY_SEND_ADMIT_PER_MINUTE", "0"},
		{"RELAY_SEND_PER_MINUTE", "0"},
		{"RELAY_CALL_SEND_PER_MINUTE", "0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.name, tc.value)
			c, err := Load()
			if err != nil {
				t.Fatal(err)
			}
			err = c.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.name+"="+tc.value) {
				t.Fatalf("%s=%s: Validate = %v, want an error naming the variable and value", tc.name, tc.value, err)
			}
		})
	}
}

func TestValidateReportsEveryProblemAtOnce(t *testing.T) {
	t.Setenv("RELAY_MAX_MESSAGES", "0")
	t.Setenv("RELAY_SEND_BURST", "0")
	c, _ := Load()
	err := c.Validate()
	if err == nil || !strings.Contains(err.Error(), "RELAY_MAX_MESSAGES") || !strings.Contains(err.Error(), "RELAY_SEND_BURST") {
		t.Fatalf("Validate = %v, want both variables named", err)
	}
}

func TestValidateOnlyChecksTheProxyHopsOnceTheHeaderIsTrusted(t *testing.T) {
	t.Setenv("RELAY_TRUST_PROXY_HOPS", "0")
	c, _ := Load()
	if err := c.Validate(); err != nil {
		t.Errorf("hops=0 with the proxy header ignored = %v, want ok", err)
	}
	t.Setenv("RELAY_TRUST_PROXY", "true")
	c, _ = Load()
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "RELAY_TRUST_PROXY_HOPS=0") {
		t.Errorf("hops=0 with the proxy header trusted = %v, want an error naming it", err)
	}
	t.Setenv("RELAY_TRUST_PROXY_HOPS", "-3")
	c, _ = Load()
	if err := c.Validate(); err == nil {
		t.Error("hops=-3 with the proxy header trusted validated, want an error")
	}
}

func TestValidateLeavesTheDocumentedZeroDisablesKnobsAlone(t *testing.T) {
	for _, name := range []string{
		"RELAY_MAX_REGISTRATIONS", "RELAY_SEND_TIMEOUT_SECONDS", "RELAY_TOKEN_RETENTION_DAYS",
		"RELAY_MAX_TOKENS_PER_KEY", "RELAY_MAX_KEYS_PER_TOKEN", "RELAY_BINDING_IDLE_DAYS",
	} {
		t.Setenv(name, "0")
	}
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Validate(); err != nil {
		t.Errorf("zero-disables knobs failed validation: %v", err)
	}
}

func TestAdminEnabledNeedsALongEnoughToken(t *testing.T) {
	cases := map[string]bool{
		"":       false,
		"secret": false,
		strings.Repeat("x", MinAdminTokenChars-1): false,
		strings.Repeat("x", MinAdminTokenChars):   true,
	}
	for token, want := range cases {
		if got := (Config{AdminToken: token}).AdminEnabled(); got != want {
			t.Errorf("AdminEnabled with a %d char token = %v, want %v", len(token), got, want)
		}
	}
}

// slimServerRelayTimeoutSeconds is how long slim-m's server waits for a send (RELAY_TIMEOUT in
// slimm-server's push/relay.rs, which pins the same pairing). A relay deadline at or past it
// means a slow provider makes the server give up before it sees any per-token result.
const slimServerRelayTimeoutSeconds = 10

func TestDefaultSendDeadlineStaysUnderTheServersTimeout(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.SendTimeoutSeconds >= slimServerRelayTimeoutSeconds {
		t.Errorf("default send deadline %ds is not under the server's %ds relay timeout", c.SendTimeoutSeconds, slimServerRelayTimeoutSeconds)
	}
}

func TestHTTPWriteTimeoutFollowsTheSendDeadline(t *testing.T) {
	for seconds, want := range map[int]time.Duration{
		8:   38 * time.Second,
		120: 150 * time.Second,
		0:   0,
		-1:  0,
	} {
		c := Config{SendTimeoutSeconds: seconds}
		if got := c.HTTPWriteTimeout(); got != want {
			t.Errorf("send deadline %ds: write timeout = %v, want %v", seconds, got, want)
		}
		if seconds > 0 && c.HTTPWriteTimeout() <= time.Duration(seconds)*time.Second {
			t.Errorf("send deadline %ds: the write timeout would cut off the response of a request that used all of it", seconds)
		}
	}
}
