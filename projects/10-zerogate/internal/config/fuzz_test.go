package config

import (
	"bytes"
	"net/netip"
	"os"
	"testing"
)

// The settings are from the admin, so this is not about an attack. It is about mistakes: what comes through here
// must be safe, whatever he has written.
func FuzzSettings(f *testing.F) {
	for _, name := range []string{"zerogate.json", "zerogate-tls.json"} {
		data, err := os.ReadFile("../../examples/" + name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Add([]byte(`{"routes": [` + route + `], ` + open + `"listen": "127.0.0.1:0"}`))
	f.Add([]byte(`{"routes": [` + route + `], ` + goodTokens + `, ` + rules + `}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Parse(bytes.NewReader(data))
		if err != nil {
			return
		}
		address, err := netip.ParseAddrPort(cfg.Listen)
		if err != nil {
			t.Errorf("%q: listen: %v", data, err)
		}
		if !address.Addr().IsLoopback() && (cfg.TLS == nil || cfg.WithoutLogin && !cfg.TLS.RequireClientCertificate) {
			t.Errorf("%q: everybody can read this, or come in", data)
		}
		if !cfg.WithoutLogin && (len(cfg.Policy.Rules) == 0 || cfg.Tokens.Issuer == "" || cfg.Tokens.Audience == "" ||
			cfg.Tokens.KeysURL.URL == nil || !cfg.Tokens.KeysURL.IsSafe() || len(cfg.Tokens.Algorithms) == 0) {
			t.Errorf("%q: nobody can be checked", data)
		}
		for _, rule := range cfg.Policy.Rules {
			if rule.Effect != "allow" && rule.Effect != "deny" || (rule.Users == nil) == (rule.Groups == nil) || len(rule.Hosts) == 0 {
				t.Errorf("%q: the rule %+v", data, rule)
			}
		}
		// In net/http, a 0 means "for ever" or "no limit".
		for _, limit := range []int64{
			int64(cfg.Timeouts.Header.Duration), int64(cfg.Timeouts.Connect.Duration), int64(cfg.Timeouts.Answer.Duration),
			int64(cfg.Timeouts.Total.Duration), int64(cfg.Timeouts.Idle.Duration), int64(cfg.Limits.HeaderBytes),
			int64(cfg.Limits.HeaderCount), cfg.Limits.BodyBytes, int64(cfg.Limits.Connections),
			int64(cfg.Limits.ConnectionsPerAddress),
		} {
			if limit <= 0 {
				t.Errorf("%q: there is no limit: %+v, %+v", data, cfg.Timeouts, cfg.Limits)
			}
		}
		if len(cfg.Routes) == 0 {
			t.Errorf("%q: there are no services", data)
		}
	})
}
