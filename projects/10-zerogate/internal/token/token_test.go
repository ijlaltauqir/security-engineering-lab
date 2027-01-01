package token

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

func encode(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func TestGoodTokens(t *testing.T) {
	v, _, _ := start()
	for algorithm, signer := range signers {
		accepted(t, v, algorithm, fakeidp.Sign(signer, head(algorithm), alice()), "alice")
	}
	now := float64(time.Now().Unix())
	for name, changes := range map[string]map[string]any{
		"a list":             {"aud": []string{"shop", "zerogate"}},
		"a fraction":         {"exp": now + 20.5, "nbf": now - 0.5},
		"unknown claims":     {"email": "a@example.com", "groups": []string{"x"}, "SUB": "admin"},
		"far in the future":  {"exp": 1e300},
		"a name with spaces": {"sub": "~Alice B. Example~"},
	} {
		user := alice()["sub"]
		if changed, ok := changes["sub"]; ok {
			user = changed
		}
		accepted(t, v, name, fakeidp.Sign(ecKey, head("ES256"), with(alice(), changes)), user.(string))
	}
	for _, kind := range []any{nil, "jwt", "at+jwt", "application/at+jwt", "AT+JWT"} {
		header := with(head("ES256"), map[string]any{"typ": kind})
		accepted(t, v, "a type", fakeidp.Sign(ecKey, header, alice()), "alice")
	}
}

// With "none", the token says that it has no signature. Some libraries found this correct.
func TestAlgorithmNone(t *testing.T) {
	v, provider, _ := start()
	good := strings.Split(fakeidp.Sign(rsaKey, head("RS256"), alice()), ".")
	for _, name := range []any{"none", "None", "NONE", "nOnE", "", nil} {
		header := encode(must(json.Marshal(with(head("RS256"), map[string]any{"alg": name}))))
		for _, signature := range []string{"", good[2]} {
			refused(t, v, "none", header+"."+good[1]+"."+signature, "is not allowed")
		}
	}
	if provider.count() != 0 {
		t.Error("a token that is wrong already was a reason to ask the provider")
	}
}

// Key confusion: the attacker takes the public key, which everybody can download, and uses it as the
// password of an HMAC. A library that believes the "HS256" in the token does the same, and is happy.
func TestThePublicKeyIsNoPassword(t *testing.T) {
	v, _, _ := start()
	der := must(x509.MarshalPKIXPublicKey(rsaKey.Public()))
	passwords := map[string][]byte{
		"PEM":     pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}),
		"DER":     der,
		"PKCS#1":  x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey),
		"modulus": rsaKey.N.Bytes(),
		"JWK":     must(json.Marshal(fakeidp.JWK("RS256", rsaKey.Public()))),
		"nothing": nil,
	}
	for name, password := range passwords {
		for _, algorithm := range []string{"HS256", "RS256"} {
			header := with(head("RS256"), map[string]any{"alg": algorithm})
			content := encode(must(json.Marshal(header))) + "." + encode(must(json.Marshal(alice())))
			mac := hmac.New(sha256.New, password)
			mac.Write([]byte(content))
			want := map[string]string{"HS256": "is not allowed", "RS256": "the signature is wrong"}[algorithm]
			refused(t, v, name+" "+algorithm, content+"."+encode(mac.Sum(nil)), want)
		}
	}
	// Also if somebody allows it by mistake: none of our keys is for HS256.
	v.algorithms = append(v.algorithms, "HS256")
	header := with(head("HS256"), map[string]any{"kid": "RS256"})
	refused(t, v, "allowed", fakeidp.Sign(rsaKey, header, alice()), `is for RS256, and the token says HS256`)
}

// Each key has one algorithm, and the token cannot choose another one for it.
func TestAKeyHasOnlyOneAlgorithm(t *testing.T) {
	v, _, _ := start()
	for kid := range signers {
		for algorithm, signer := range signers {
			if kid != algorithm {
				header := with(head(algorithm), map[string]any{"kid": kid})
				refused(t, v, kid+" as "+algorithm, fakeidp.Sign(signer, header, alice()), "is for "+kid)
			}
		}
	}
	for _, algorithm := range []string{"RS384", "RS512", "PS256", "ES384", "rs256", "Ed25519"} {
		header := with(head("RS256"), map[string]any{"alg": algorithm})
		refused(t, v, algorithm, fakeidp.Sign(rsaKey, header, alice()), "is not allowed")
	}
	v.algorithms = []string{"ES256"}
	refused(t, v, "not in the list", fakeidp.Sign(rsaKey, head("RS256"), alice()), `"RS256" is not allowed`)
	accepted(t, v, "in the list", fakeidp.Sign(ecKey, head("ES256"), alice()), "alice")
}

// The token may say which key it needs. It may not bring the key, or say where to get it.
func TestTheTokenCannotBringItsKey(t *testing.T) {
	v, provider, _ := start()
	own := fakeidp.JWK("ES256", stranger.Public())
	for name, changes := range map[string]map[string]any{
		"jwk":     {"jwk": own},
		"jku":     {"jku": "https://evil.example/keys"},
		"x5u":     {"x5u": "https://evil.example/cert"},
		"nothing": {},
	} {
		header := with(head("ES256"), changes)
		refused(t, v, name, fakeidp.Sign(stranger, header, alice()), "the signature is wrong")
		header["kid"] = "own"
		refused(t, v, name, fakeidp.Sign(stranger, header, alice()), `"own": the provider has no such key`)
	}
	for _, address := range provider.addresses() {
		if address != keysURL {
			t.Errorf("the gate asked %s", address)
		}
	}
}

func TestTheHeader(t *testing.T) {
	v, _, _ := start()
	for name, test := range map[string]struct {
		changes map[string]any
		want    string
	}{
		"no key":        {map[string]any{"kid": nil}, "does not name its key"},
		"an empty key":  {map[string]any{"kid": ""}, "does not name its key"},
		"a path":        {map[string]any{"kid": "../../dev/null"}, "no such key"},
		"crit":          {map[string]any{"crit": []string{"exp"}}, "extensions"},
		"an empty crit": {map[string]any{"crit": []string{}}, "extensions"},
		"a logout":      {map[string]any{"typ": "logout+jwt"}, `"logout+jwt" is not for a login`},
		"kid as number": {map[string]any{"kid": 5}, "header:"},
	} {
		token := fakeidp.Sign(ecKey, with(head("ES256"), test.changes), alice())
		refused(t, v, name, token, test.want)
	}
	header := `{"alg":"ES256","kid":"ES256","crit":null}`
	refused(t, v, "crit is null", fakeidp.SignText(ecKey, header, `{}`), "extensions")
	header = `{"alg":"none","alg":"ES256","kid":"ES256"}`
	refused(t, v, "two alg", fakeidp.SignText(ecKey, header, `{}`), "duplicate")
}

func TestTheForm(t *testing.T) {
	v, _, _ := start()
	good := fakeidp.Sign(ecKey, head("ES256"), alice())
	parts := strings.Split(good, ".")
	for name, test := range map[string]struct{ text, want string }{
		"nothing":       {"", "3 parts, and this has 1"},
		"two parts":     {parts[0] + "." + parts[1], "this has 2"},
		"four parts":    {good + ".", "this has 4"},
		"encrypted":     {"a.b.c.d.e", "this has 5"},
		"only points":   {"..", "header:"},
		"no base64":     {"{}." + parts[1] + "." + parts[2], "header: illegal base64"},
		"no JSON":       {encode([]byte("hello")) + "." + parts[1] + "." + parts[2], "header:"},
		"more JSON":     {encode([]byte("{} {}")) + "." + parts[1] + "." + parts[2], "header:"},
		"a space":       {good + " ", "signature: illegal base64"},
		"a '='":         {good + "==", "signature: illegal base64"},
		"a line break":  {good + "\n", "signature: there is a line break"},
		"a break first": {"\r" + good, "header: there is a line break"},
		"too large":     {good + strings.Repeat("A", 8192-len(good)+1), "larger than 8192 bytes"},
		"largest":       {good + strings.Repeat("A", 8192-len(good)), "the signature is wrong"},
	} {
		refused(t, v, name, test.text, test.want)
	}
}

func TestEveryChangeBreaksTheSignature(t *testing.T) {
	v, _, _ := start()
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for algorithm, signer := range signers {
		good := fakeidp.Sign(signer, head(algorithm), alice())
		for i := range good {
			if good[i] == '.' {
				continue
			}
			// The next letter. At the end of a part, this changes only bits that nobody reads, so a
			// reader that is not strict would see the same token.
			next := letters[(strings.IndexByte(letters, good[i])+1)%64]
			refused(t, v, algorithm, good[:i]+string(next)+good[i+1:], "")
		}
		// The signature of one token is not good for another one.
		other := fakeidp.Sign(signer, head(algorithm), with(alice(), map[string]any{"sub": "admin"}))
		a, b := strings.Split(good, "."), strings.Split(other, ".")
		refused(t, v, algorithm, b[0]+"."+b[1]+"."+a[2], "the signature is wrong")
		refused(t, v, algorithm, a[0]+"."+a[1]+".", "the signature is wrong")
	}
}

func TestSignaturesOfECDSA(t *testing.T) {
	v, _, _ := start()
	good := fakeidp.Sign(ecKey, head("ES256"), alice())
	end := strings.LastIndexByte(good, '.')
	hash := sha256.Sum256([]byte(good[:end]))
	r, s, err := ecdsa.Sign(rand.Reader, ecKey, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	both := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	accepted(t, v, "our own", good[:end+1]+encode(both), "alice")

	order := ecKey.Params().N.FillBytes(make([]byte, 32))
	for name, signature := range map[string][]byte{
		// With two zeros, the mathematics is right for every text if nobody forbids them. Java had
		// this mistake in 2022 (CVE-2022-21449).
		"zeros":     make([]byte, 64),
		"the order": append(order, order...),
		"ASN.1":     must(asn1.Marshal(struct{ R, S *big.Int }{r, s})),
		"short":     both[:63],
		"long":      append([]byte{0}, both...),
		"longer":    append(both, 0),
	} {
		refused(t, v, name, good[:end+1]+encode(signature), "the signature is wrong")
	}
}

func TestClaims(t *testing.T) {
	v, _, _ := start()
	sign := func(changes map[string]any) string {
		return fakeidp.Sign(ecKey, head("ES256"), with(alice(), changes))
	}
	for name, test := range map[string]struct {
		changes map[string]any
		want    string
	}{
		"another issuer":      {map[string]any{"iss": "https://evil.example"}, `from "https://evil.example"`},
		"a '/' more":          {map[string]any{"iss": issuer + "/"}, "the token is from"},
		"no issuer":           {map[string]any{"iss": nil}, `from ""`},
		"another program":     {map[string]any{"aud": "shop"}, `for ["shop"]`},
		"other programs":      {map[string]any{"aud": []string{"a", "zerogate2"}}, `for ["a" "zerogate2"]`},
		"large letters":       {map[string]any{"aud": "Zerogate"}, "the token is for"},
		"no audience":         {map[string]any{"aud": nil}, "the token is for []"},
		"an empty list":       {map[string]any{"aud": []string{}}, "the token is for []"},
		"audience as number":  {map[string]any{"aud": 5}, "claims:"},
		"a list in the list":  {map[string]any{"aud": []any{[]string{"zerogate"}}}, "claims:"},
		"no end":              {map[string]any{"exp": nil}, "is over since"},
		"end as text":         {map[string]any{"exp": "9999999999"}, "claims:"},
		"end before 1970":     {map[string]any{"exp": -1e300}, "is over since"},
		"begin in the future": {map[string]any{"nbf": time.Now().Unix() + 100}, "begins in"},
		"begin far away":      {map[string]any{"nbf": 1e300}, "begins in"},
		"nobody":              {map[string]any{"sub": nil}, "does not say who"},
		"an empty name":       {map[string]any{"sub": ""}, "does not say who"},
		"a number":            {map[string]any{"sub": 7}, "claims:"},
		// A header loses spaces at the end, and so this would be the admin.
		"a space at the end":   {map[string]any{"sub": "admin "}, "does not fit"},
		"a space at the start": {map[string]any{"sub": " admin"}, "does not fit"},
		"a line break":         {map[string]any{"sub": "a\r\nX-Zerogate-User: admin"}, "does not fit"},
		"a zero":               {map[string]any{"sub": "admin\x00"}, "does not fit"},
		"DEL":                  {map[string]any{"sub": "admin\x7f"}, "does not fit"},
		"not ASCII":            {map[string]any{"sub": "аdmin"}, "does not fit"}, // a Cyrillic а
		"too long":             {map[string]any{"sub": strings.Repeat("a", 256)}, "does not fit"},
	} {
		refused(t, v, name, sign(test.changes), test.want)
	}
	longest := strings.Repeat("a", 255)
	accepted(t, v, "longest", sign(map[string]any{"sub": longest}), longest)

	for name, test := range map[string]struct{ claims, want string }{
		"two users": {`{"sub":"alice","sub":"admin"}`, "duplicate"},
		"no object": {`["alice"]`, "claims:"},
		"nothing":   {``, "claims:"},
		"too large": {`{"exp":1e999}`, "claims:"},
		"no UTF-8":  {"{\"sub\":\"\xff\"}", "claims:"},
	} {
		refused(t, v, name, fakeidp.SignText(ecKey, `{"alg":"ES256","kid":"ES256"}`, test.claims), test.want)
	}
}

// Who has no signature of the provider learns nothing, not even in the log.
func TestTheSignatureComesFirst(t *testing.T) {
	v, _, _ := start()
	refused(t, v, "all wrong", fakeidp.SignText(stranger, `{"alg":"ES256","kid":"ES256"}`, `no JSON`),
		"the signature is wrong")
}

func TestTheClock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		v, _, _ := start()
		now := time.Now().Unix()
		token := fakeidp.Sign(ecKey, head("ES256"), with(alice(), map[string]any{"nbf": now + 60, "exp": now + 120}))
		refused(t, v, "too early", token, "the token begins in 60 seconds")
		time.Sleep(29 * time.Second)
		refused(t, v, "too early", token, "the token begins in 31 seconds")
		time.Sleep(time.Second)
		accepted(t, v, "with the leeway", token, "alice")
		time.Sleep(119 * time.Second)
		accepted(t, v, "the last second", token, "alice")
		time.Sleep(time.Second)
		refused(t, v, "over", token, "the token is over since 30 seconds")
	})
}

// An ID token is the answer to one login of one client. Everything else in it is checked as in TestGoodTokens.
func TestVerifyLogin(t *testing.T) {
	v, _, _ := start()
	sign := func(changes map[string]any) string {
		all := with(alice(), map[string]any{"aud": "gate", "nonce": "n-1"})
		return fakeidp.Sign(ecKey, head("ES256"), with(all, changes))
	}
	for name, changes := range map[string]map[string]any{"a text": nil, "a list": {"aud": []string{"gate"}}} {
		if who, err := v.VerifyLogin(sign(changes), "gate", "n-1"); who.User != "alice" || err != nil {
			t.Errorf("%s: %+v, %v", name, who, err)
		}
	}
	for name, test := range map[string]struct {
		changes map[string]any
		nonce   string
		want    string
	}{
		"another nonce":    {nil, "n-2", "from another login"},
		"another case":     {nil, "N-1", "from another login"},
		"no nonce":         {map[string]any{"nonce": nil}, "n-1", "from another login"},
		"no nonce at all":  {map[string]any{"nonce": nil}, "", "from another login"},
		"for programs":     {map[string]any{"aud": "zerogate"}, "n-1", "is for"},
		"also for others":  {map[string]any{"aud": []string{"gate", "shop"}}, "n-1", "also for others"},
		"two times for us": {map[string]any{"aud": []string{"gate", "gate"}}, "n-1", "also for others"},
		"over":             {map[string]any{"exp": 1}, "n-1", "is over"},
		"another provider": {map[string]any{"iss": "https://evil.example"}, "n-1", "is from"},
		"no user":          {map[string]any{"sub": nil}, "n-1", "does not say who"},
	} {
		who, err := v.VerifyLogin(sign(test.changes), "gate", test.nonce)
		if !reflect.DeepEqual(who, policy.Person{}) || err == nil || !strings.Contains(err.Error(), test.want) {
			t.Errorf("%s: %+v, %v", name, who, err)
		}
	}
	// The other direction: an ID token is not for programs.
	refused(t, v, "an ID token", sign(nil), `the token is for ["gate"]`)
	parts := strings.Split(sign(nil), ".")
	if who, err := v.VerifyLogin(parts[0]+"."+parts[1]+".", "gate", "n-1"); who.User != "" || err == nil {
		t.Errorf("without a signature: %+v, %v", who, err)
	}
}

// "In no group" and "we do not know" are different things, because a rule can forbid something for a group.
func TestGroups(t *testing.T) {
	v, _, _ := start()
	known := func(names ...string) policy.Person {
		return policy.Person{User: "alice", Groups: append([]string{}, names...)}
	}
	unknown := policy.Person{User: "alice", GroupsUnknown: true}
	check := func(name string, changes map[string]any, want policy.Person) {
		t.Helper()
		// The same for a program with a token, and for a login in a browser.
		got, err := v.Verify(fakeidp.Sign(ecKey, head("ES256"), with(alice(), changes)))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, and not %+v, error %v", name, got, want, err)
		}
		changes = with(with(alice(), changes), map[string]any{"aud": "gate", "nonce": "n-1"})
		got, err = v.VerifyLogin(fakeidp.Sign(ecKey, head("ES256"), changes), "gate", "n-1")
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s, with a login: %+v, and not %+v, error %v", name, got, want, err)
		}
	}
	check("two", map[string]any{"groups": []string{"staff", "Köln "}}, known("staff", "Köln "))
	check("an empty list", map[string]any{"groups": []string{}}, known())
	check("another name", map[string]any{"Groups": []string{"staff"}, "roles": []string{"staff"}}, unknown)
	for name, value := range map[string]any{
		// With more than 200 groups, Microsoft Entra ID writes no list, but an address with the list.
		"nothing":  nil,
		"a text":   "staff,contractors",
		"a number": 7,
		"mixed":    []any{"staff", 7},
		"an object": map[string]any{
			"staff": true,
		},
	} {
		check(name, map[string]any{"groups": value}, unknown)
	}
	v.groupsClaim = "https://example.com/roles"
	check("a long name", map[string]any{"groups": []string{"x"}, "https://example.com/roles": []string{"staff"}}, known("staff"))

	const start = `{"iss":"` + issuer + `","aud":"zerogate","sub":"alice","exp":9999999999,`
	v.groupsClaim = "groups"
	got, err := v.Verify(fakeidp.SignText(ecKey, `{"alg":"ES256","kid":"ES256"}`, start+`"groups":null}`))
	if err != nil || !reflect.DeepEqual(got, unknown) {
		t.Errorf("null: %+v, error %v", got, err)
	}
	refused(t, v, "two lists", fakeidp.SignText(ecKey, `{"alg":"ES256","kid":"ES256"}`,
		start+`"groups":["contractors"],"groups":["staff"]}`), "duplicate")
}
