package token

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/fakeidp"
)

// The other tests use signatures that I made myself. If I had misunderstood something, both sides would
// have the same mistake. These three are from the standards: RFC 7515 (A.2, A.3) and RFC 8037 (A.4).
func TestTheExamplesOfTheStandards(t *testing.T) {
	const claims = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
	for name, test := range map[string]struct {
		key                map[string]any
		content, signature string
	}{
		"RS256": {
			map[string]any{"kty": "RSA", "e": "AQAB", "n": "" +
				"ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4" +
				"d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5re" +
				"xMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxX" +
				"FvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ"},
			"eyJhbGciOiJSUzI1NiJ9." + claims,
			"cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5" +
				"jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb" +
				"1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QO" +
				"YEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw",
		},
		"ES256": {
			map[string]any{"kty": "EC", "crv": "P-256",
				"x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
				"y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"},
			"eyJhbGciOiJFUzI1NiJ9." + claims,
			"DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q",
		},
		"EdDSA": {
			map[string]any{"kty": "OKP", "crv": "Ed25519", "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"},
			"eyJhbGciOiJFZERTQSJ9.RXhhbXBsZSBvZiBFZDI1NTE5IHNpZ25pbmc",
			"hgyY0il_MGCjP0JzlnLWG1PPOt7-09PGcvMg3AIbQR6dWbhijcNR4ki4iylGjg5BhVsPt9g7sVvpAr_MuM0KAg",
		},
	} {
		test.key["kid"] = "a"
		keys, ignored, err := parseKeys(must(json.Marshal(map[string]any{"keys": []any{test.key}})))
		if err != nil || len(ignored) != 0 || keys["a"].algorithm != name {
			t.Fatalf("%s: %v, %v, %v", name, keys, ignored, err)
		}
		if !keys["a"].hasSigned(test.content, must(decodeBytes(test.signature))) {
			t.Errorf("%s: the signature of the standard is wrong", name)
		}
		if keys["a"].hasSigned(test.content+"x", must(decodeBytes(test.signature))) {
			t.Errorf("%s: the signature is also good for another text", name)
		}
	}
}

func TestAKeyWithoutATypeSignsNothing(t *testing.T) {
	if (key{}).hasSigned("", nil) {
		t.Error("an empty key has signed something")
	}
}

// modulus is an odd number with this many bits. It is no real key, but nobody can see this from outside.
func modulus(bits uint) string {
	return encode(new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), bits-1), big.NewInt(1)).Bytes())
}

func TestKeysThatWeDoNotUse(t *testing.T) {
	rsaPublic := func() map[string]any { return fakeidp.JWK("a", rsaKey.Public()) }
	ecPublic := func() map[string]any { return fakeidp.JWK("a", ecKey.Public()) }
	edPublic := func() map[string]any { return fakeidp.JWK("a", edKey.Public()) }

	for name, test := range map[string]struct {
		key     map[string]any
		changes map[string]any
		want    string
	}{
		"no name":         {ecPublic(), map[string]any{"kid": nil}, "no kid"},
		"private":         {ecPublic(), map[string]any{"d": "AAAA"}, "private part is public"},
		"for encryption":  {ecPublic(), map[string]any{"use": "enc"}, "not for signatures"},
		"to sign":         {ecPublic(), map[string]any{"key_ops": []string{"sign"}}, "not for signatures"},
		"for nothing":     {ecPublic(), map[string]any{"key_ops": []string{}}, "not for signatures"},
		"a secret":        {map[string]any{"kty": "oct", "k": "c2VjcmV0", "kid": "a"}, nil, `"oct" ""`},
		"no type":         {ecPublic(), map[string]any{"kty": nil}, "is not possible"},
		"another curve":   {ecPublic(), map[string]any{"crv": "P-384"}, `"EC" "P-384" is not possible`},
		"for exchange":    {edPublic(), map[string]any{"crv": "X25519"}, `"OKP" "X25519" is not possible`},
		"RSA for HMAC":    {rsaPublic(), map[string]any{"alg": "HS256"}, `is for "HS256", and not for RS256`},
		"RSA with PSS":    {rsaPublic(), map[string]any{"alg": "PS256"}, `is for "PS256", and not for RS256`},
		"no modulus":      {rsaPublic(), map[string]any{"n": nil}, "has 0 bits"},
		"damaged modulus": {rsaPublic(), map[string]any{"n": "!"}, "illegal base64"},
		"2047 bits":       {rsaPublic(), map[string]any{"n": modulus(2047)}, "has 2047 bits"},
		"8193 bits":       {rsaPublic(), map[string]any{"n": modulus(8193)}, "has 8193 bits"},
		"no exponent":     {rsaPublic(), map[string]any{"e": nil}, "the exponent"},
		"damaged":         {rsaPublic(), map[string]any{"e": "AQAB="}, "illegal base64"},
		"exponent 1":      {rsaPublic(), map[string]any{"e": "AQ"}, "the exponent"},
		"exponent 3":      {rsaPublic(), map[string]any{"e": "Aw"}, "the exponent"},
		// 2^64 + 65537. As an int64, this would be 65537.
		"large exponent": {rsaPublic(), map[string]any{"e": "AQAAAAAAAQAB"}, "the exponent"},
		"not on the curve": {ecPublic(), map[string]any{"x": encode(make([]byte, 32))},
			"not on curve"},
		"no y":          {ecPublic(), map[string]any{"y": nil}, "32 bytes"},
		"damaged x":     {ecPublic(), map[string]any{"x": "!"}, "illegal base64"},
		"damaged y":     {ecPublic(), map[string]any{"y": "!"}, "illegal base64"},
		"x is 33 bytes": {ecPublic(), map[string]any{"x": encode(make([]byte, 33)), "y": encode(make([]byte, 31))}, "32 bytes"},
		"y is 33 bytes": {ecPublic(), map[string]any{"y": encode(make([]byte, 33))}, "32 bytes"},
		// ed25519.Verify stops the program if the key has a wrong length.
		"short Ed25519":   {edPublic(), map[string]any{"x": encode(make([]byte, 31))}, "32 bytes"},
		"damaged Ed25519": {edPublic(), map[string]any{"x": "!"}, "illegal base64"},
	} {
		good := fakeidp.JWK("good", stranger.Public())
		set := map[string]any{"keys": []any{with(test.key, test.changes), good}}
		keys, ignored, err := parseKeys(must(json.Marshal(set)))
		if err != nil || len(keys) != 1 || keys["good"].algorithm != "ES256" {
			t.Errorf("%s: %v, %v", name, keys, err)
		}
		if len(ignored) != 1 || !strings.Contains(ignored[0], test.want) {
			t.Errorf("%s: ignored is %q, and not %q", name, ignored, test.want)
		}
	}
}

// These are all keys of this kind, from the list in libsodium. For each of them, Mallory needs no private key.
func TestKeysForWhichEverybodyCanSign(t *testing.T) {
	signature := make([]byte, 64)
	signature[0] = 1
	for _, text := range []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	} {
		public := must(hex.DecodeString(text))
		for _, sign := range []byte{0, 0x80} { // the last bit says left or right
			public[31] = public[31]&0x7f | sign
			// She only changes something in the text until it fits. This shows that the attack is real.
			forged := 0
			for i := range 200 {
				if ed25519.Verify(public, fmt.Append(nil, "admin ", i), signature) {
					forged++
				}
			}
			_, err := jwk{Type: "OKP", Curve: "Ed25519", ID: "a", X: encode(public)}.parse()
			if forged == 0 || err == nil || !strings.Contains(err.Error(), "everybody can write a signature") {
				t.Errorf("%x: false signatures: %d, error %v", public, forged, err)
			}
		}
	}
	for range 200 {
		if public, _, err := ed25519.GenerateKey(nil); err != nil || isForgeable(public) {
			t.Errorf("%x is a normal key", public)
		}
	}
}

func TestKeysThatWeUse(t *testing.T) {
	for name, changes := range map[string]map[string]any{
		"everything": {"use": "sig", "key_ops": []string{"sign", "verify"}, "alg": "RS256", "x5c": []string{"?"}},
		"nothing":    {},
		"largest":    {"n": modulus(8192)},
	} {
		entry := with(fakeidp.JWK("a", rsaKey.Public()), changes)
		keys, ignored, err := parseKeys(must(json.Marshal(map[string]any{"keys": []any{entry}})))
		if err != nil || len(ignored) != 0 || keys["a"].algorithm != "RS256" {
			t.Errorf("%s: %v, %q, %v", name, keys, ignored, err)
		}
	}
}

func TestBadSets(t *testing.T) {
	twice := []any{fakeidp.JWK("a", ecKey.Public()), fakeidp.JWK("a", stranger.Public())}
	for text, want := range map[string]string{
		``:                         "EOF",
		`<html>`:                   "invalid character",
		`[]`:                       "JSON array",
		`{}`:                       `there is no list "keys"`,
		`{"error": "try again"}`:   `there is no list "keys"`,
		`{"keys": null}`:           `there is no list "keys"`,
		`{"keys": {}}`:             "JSON object",
		`{"keys": [5]}`:            "JSON number",
		`{"keys": [], "keys": []}`: "duplicate",
		`{"keys": [{"kid": 5}]}`:   "JSON number",
		string(must(json.Marshal(map[string]any{"keys": twice}))): `the key "a" is there twice`,
	} {
		keys, _, err := parseKeys([]byte(text))
		if err == nil || keys != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.60s: %v, and not %q", text, err, want)
		}
	}
	// This is no mistake. The provider says that no key is good.
	if keys, ignored, err := parseKeys([]byte(`{"keys": []}`)); err != nil || len(keys)+len(ignored) != 0 {
		t.Errorf("an empty list: %v, %v, %v", keys, ignored, err)
	}
}

// Some numbers are short, and then they need a zero in front. This is 1 of 256 keys, so without the
// full length, a login would fail only sometimes.
func TestShortNumbersInAKey(t *testing.T) {
	for {
		short := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
		point := must(short.PublicKey.Bytes())
		if point[1] != 0 {
			continue
		}
		entry := fakeidp.JWK("a", short.Public())
		keys, ignored, err := parseKeys(must(json.Marshal(map[string]any{"keys": []any{entry}})))
		if err != nil || len(ignored) != 0 || !short.PublicKey.Equal(keys["a"].public) {
			t.Errorf("%v, %v", ignored, err)
		}
		entry["x"] = encode(slices.Clone(point[2:33]))
		_, ignored, _ = parseKeys(must(json.Marshal(map[string]any{"keys": []any{entry}})))
		if len(ignored) != 1 {
			t.Error("a key with 31 bytes came through")
		}
		return
	}
}
