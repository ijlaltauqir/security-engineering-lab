package token

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

const (
	goodHeader = `{"alg":"EdDSA","kid":"EdDSA","typ":"JWT"}`
	goodClaims = `{"iss":"` + issuer + `","aud":"zerogate","sub":"alice","exp":4102444800,"groups":["staff"]}` // until 2100
)

// The fuzzer starts many processes, and all of them need the same key. With a random one, a token that is good
// in one process would be false in the next one.
var fixedKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))

func startWithFixedKey() *Verifier {
	v, provider, _ := start()
	provider.publish(fakeidp.JWK("EdDSA", fixedKey.Public()))
	return v
}

// The fuzzer has one good token, and tries to make another one from it. Nobody can do this without the key.
func FuzzToken(f *testing.F) {
	good := fakeidp.SignText(fixedKey, goodHeader, goodClaims)
	parts := strings.Split(good, ".")
	none := fakeidp.SignText(fixedKey, `{"alg":"none","kid":"EdDSA"}`, goodClaims)
	for _, text := range []string{
		good, none, "", "..", good + ".", good + "=", good + "\n", " " + good, parts[0] + ".." + parts[2],
		parts[0] + "." + parts[1] + ".", parts[1] + "." + parts[0] + "." + parts[2], strings.ToUpper(good),
	} {
		f.Add(text)
	}
	// The last letter has four bits that mean nothing. With other ones, a careless program reads the same token.
	last := len(good) - 1
	f.Add(good[:last] + string(good[last]+1))
	v := startWithFixedKey()
	f.Fuzz(func(t *testing.T, text string) {
		who, err := v.Verify(text)
		if (err == nil) != (text == good) {
			t.Errorf("%q: this is %+v, error %v", text, who, err)
		}
		if err != nil && who.User != "" {
			t.Errorf("%q: there is an error and a user %q", text, who.User)
		}
	})
}

// Here, the provider signs everything, also nonsense. What the gate believes must then be exactly what another
// JSON package reads in the same text, and the name must still be the same behind the gate.
func FuzzClaims(f *testing.F) {
	for _, test := range [][2]string{
		{goodHeader, goodClaims},
		{`{"alg":"EdDSA","kid":"EdDSA","crit":["x"]}`, goodClaims},
		{`{"alg":"HS256","kid":"EdDSA"}`, goodClaims},
		{goodHeader, `{"iss":"` + issuer + `","aud":["shop","zerogate"],"sub":"bob","exp":4102444800.5,"nbf":1}`},
		{goodHeader, `{"iss":"` + issuer + `","aud":"shop","sub":"alice","exp":4102444800}`},
		{goodHeader, `{"iss":"` + issuer + `","aud":"zerogate","sub":"admin ","exp":4102444800}`},
		{goodHeader, `{"iss":"` + issuer + `","aud":"zerogate","sub":"a","sub":"b","exp":4102444800}`},
		{goodHeader, `{"iss":"` + issuer + `","aud":"zerogate","sub":"a","SUB":"b","exp":1e300,"groups":null}`},
		{goodHeader, `{"iss":"` + issuer + `","aud":"zerogate","sub":"a","exp":"4102444800"}`},
	} {
		f.Add(test[0], test[1])
	}
	v := startWithFixedKey()
	f.Fuzz(func(t *testing.T, header, claims string) {
		who, err := v.Verify(fakeidp.SignText(fixedKey, header, claims))
		if err != nil {
			return
		}
		// Version 1 of the JSON package. The gate uses version 2.
		var head, said map[string]any
		if err := json.Unmarshal([]byte(header), &head); err != nil {
			t.Fatalf("header %q: %v", header, err)
		}
		if err := json.Unmarshal([]byte(claims), &said); err != nil {
			t.Fatalf("claims %q: %v", claims, err)
		}
		if head["alg"] != "EdDSA" || head["kid"] != "EdDSA" {
			t.Errorf("the header %q is good", header)
		}
		if _, ok := head["crit"]; ok {
			t.Errorf("the header %q has extensions, and is good", header)
		}
		if said["iss"] != issuer || said["sub"] != who.User {
			t.Errorf("the claims %q are good, and it is %q", claims, who.User)
		}
		list, _ := said["aud"].([]any)
		if said["aud"] != "zerogate" && !slices.Contains(list, any("zerogate")) {
			t.Errorf("the claims %q are good, but they are not for us", claims)
		}
		if ends, ok := said["exp"].(float64); !ok || ends < float64(time.Now().Add(-time.Minute).Unix()) {
			t.Errorf("the claims %q are good, but they are over", claims)
		}
		if got := throughHTTP(t, who.User); got != who.User {
			t.Errorf("the user is %q, and the upstream sees %q", who.User, got)
		}
	})
}

// throughHTTP sends a name to an upstream in a header, and gives what comes out there.
func throughHTTP(t *testing.T, user string) string {
	t.Helper()
	r := must(http.NewRequest("GET", "http://wiki.example.com/", nil))
	r.Header.Set("X-Zerogate-User", user)
	var line bytes.Buffer
	if err := r.Write(&line); err != nil {
		t.Fatalf("user %q: %v", user, err)
	}
	got, err := http.ReadRequest(bufio.NewReader(&line))
	if err != nil {
		t.Fatalf("user %q: %v", user, err)
	}
	return got.Header.Get("X-Zerogate-User")
}

// The keys come from another computer. Whatever is in them, each key that we take can be used, and no signature
// that everybody can write down is right for it.
func FuzzKeys(f *testing.F) {
	all := []map[string]any{}
	for name, signer := range signers {
		all = append(all, fakeidp.JWK(name, signer.Public()))
	}
	f.Add(must(json.Marshal(map[string]any{"keys": all})))
	f.Add([]byte(`{"keys":[{"kid":"a","kty":"OKP","crv":"Ed25519","x":"` + strings.Repeat("A", 43) + `"}]}`))
	f.Add([]byte(`{"keys":[{"kid":"a","kty":"OKP","crv":"Ed25519","x":"AQ` + strings.Repeat("A", 41) + `"}]}`))
	f.Add([]byte(`{"keys":[{"kid":"a","kty":"oct","k":"c2VjcmV0"},{"kid":"b","kty":"RSA","n":"AQAB","e":"AQ"}]}`))
	f.Add([]byte(`{"keys":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		keys, _, err := parseKeys(data)
		if err != nil && len(keys) > 0 {
			t.Errorf("%q: there are keys and an error", data)
		}
		for name, key := range keys {
			if name == "" || key.public == nil {
				t.Errorf("%q: the key %q is %+v", data, name, key)
			}
			for _, size := range []int{1, 64, 256, 1024} {
				for first := range 2 { // all zeros, and the same with a 1 at the beginning
					signature := make([]byte, size)
					signature[0] = byte(first)
					for _, content := range []string{"", "a", "b", "c", "d", "e", "f", "g"} {
						if key.hasSigned(content, signature) {
							t.Errorf("%q: key %q, text %q: everybody can write this signature", data, name, content)
						}
					}
				}
			}
		}
	})
}
