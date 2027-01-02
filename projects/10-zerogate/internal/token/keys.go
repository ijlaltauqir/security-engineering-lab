package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
)

// key is one public key of the provider. Its type decides the algorithm, and the token does not.
type key struct {
	algorithm string
	public    crypto.PublicKey
}

// jwk is a key as it is in the file of the provider (RFC 7517).
type jwk struct {
	Type       string         `json:"kty"`
	ID         string         `json:"kid"`
	Use        string         `json:"use"`
	Operations []string       `json:"key_ops"`
	Algorithm  string         `json:"alg"`
	Curve      string         `json:"crv"`
	N          string         `json:"n"`
	E          string         `json:"e"`
	X          string         `json:"x"`
	Y          string         `json:"y"`
	Private    jsontext.Value `json:"d"`
}

// parseKeys reads the keys of the provider. What we cannot use is not an error, because a provider
// can also have keys for other programs. But we say why, or nobody finds out why a token is refused.
func parseKeys(data []byte) (keys map[string]key, ignored []string, err error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &set); err != nil {
		return nil, nil, err
	}
	// An empty list is an answer: no key is valid. Without the list, this is some other JSON, such
	// as an error message.
	if set.Keys == nil {
		return nil, nil, errors.New(`there is no list "keys"`)
	}
	keys = map[string]key{}
	for _, entry := range set.Keys {
		parsed, err := entry.parse()
		if err != nil {
			ignored = append(ignored, fmt.Sprintf("%.60q: %v", entry.ID, err))
			continue
		}
		if _, twice := keys[entry.ID]; twice {
			return nil, nil, fmt.Errorf("the key %.60q is there twice", entry.ID)
		}
		keys[entry.ID] = parsed
	}
	return keys, ignored, nil
}

func (j jwk) parse() (key, error) {
	switch {
	case j.ID == "":
		return key{}, errors.New("it has no kid, so no token can name it")
	case j.Private != nil:
		return key{}, errors.New("the private part is public, so everybody can sign with it")
	case j.Use != "" && j.Use != "sig", j.Operations != nil && !slices.Contains(j.Operations, "verify"):
		return key{}, errors.New("it is not for signatures")
	}
	var parsed key
	var err error
	switch {
	case j.Type == "RSA":
		parsed.algorithm = "RS256"
		parsed.public, err = j.rsa()
	case j.Type == "EC" && j.Curve == "P-256":
		parsed.algorithm = "ES256"
		parsed.public, err = j.ecdsa()
	case j.Type == "OKP" && j.Curve == "Ed25519":
		parsed.algorithm = "EdDSA"
		parsed.public, err = j.ed25519()
	default:
		// Also "oct", a secret for HMAC. A secret that is in a public file is no secret.
		return key{}, fmt.Errorf("the type %.20q %.20q is not possible", j.Type, j.Curve)
	}
	if err != nil {
		return key{}, err
	}
	if j.Algorithm != "" && j.Algorithm != parsed.algorithm {
		return key{}, fmt.Errorf("it is for %.20q, and not for %s", j.Algorithm, parsed.algorithm)
	}
	return parsed, nil
}

func (j jwk) rsa() (*rsa.PublicKey, error) {
	n, errN := decodeBytes(j.N)
	e, errE := decodeBytes(j.E)
	if err := errors.Join(errN, errE); err != nil {
		return nil, err
	}
	modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
	if bits := modulus.BitLen(); bits < 2048 || bits > 8192 {
		return nil, fmt.Errorf("it has %d bits, and not 2048 to 8192", bits)
	}
	// Everybody uses this number. With 1, each signature would be right.
	if !exponent.IsInt64() || exponent.Int64() != 65537 {
		return nil, errors.New("the exponent is not 65537")
	}
	return &rsa.PublicKey{N: modulus, E: 65537}, nil
}

func (j jwk) ecdsa() (*ecdsa.PublicKey, error) {
	x, errX := decodeBytes(j.X)
	y, errY := decodeBytes(j.Y)
	if err := errors.Join(errX, errY); err != nil {
		return nil, err
	}
	// Both must have the full length. Together, they could have the right one and still be wrong.
	if len(x) != 32 || len(y) != 32 {
		return nil, errors.New("x and y must have 32 bytes")
	}
	// 4 means that both numbers follow. This also checks that the point is on the curve.
	point := slices.Concat([]byte{4}, x, y)
	return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
}

func (j jwk) ed25519() (ed25519.PublicKey, error) {
	x, err := decodeBytes(j.X)
	if err != nil {
		return nil, err
	}
	if len(x) != ed25519.PublicKeySize {
		return nil, errors.New("x must have 32 bytes")
	}
	if isForgeable(x) {
		return nil, errors.New("everybody can write a signature for it")
	}
	return x, nil
}

// isForgeable finds a few special keys, such as 32 zeros (points of small order). A provider could publish them by
// mistake. For them, a signature that everybody can write down is right for many texts, or for all of them. So
// we try it. For a normal key, this signature is never right.
func isForgeable(public ed25519.PublicKey) bool {
	signature := make([]byte, ed25519.SignatureSize)
	signature[0] = 1 // the first half is the neutral point, and the second half is the number 0
	for i := range 64 {
		if ed25519.Verify(public, []byte{byte(i)}, signature) {
			return true
		}
	}
	return false
}

// hasSigned checks a signature. It looks only at the type of our key. Many libraries looked at the
// "alg" of the token, and this was the mistake: then the attacker says how he is checked.
func (k key) hasSigned(content string, signature []byte) bool {
	hash := sha256.Sum256([]byte(content))
	switch public := k.public.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(public, crypto.SHA256, hash[:], signature) == nil
	case *ecdsa.PublicKey:
		// In a token, these are only two numbers, and not ASN.1 as in a certificate.
		if len(signature) != 64 {
			return false
		}
		r, s := new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])
		return ecdsa.Verify(public, hash[:], r, s)
	case ed25519.PublicKey:
		return ed25519.Verify(public, []byte(content), signature)
	}
	return false
}

// decodeBytes reads base64 as it is in tokens and keys. There is only one text for the same bytes:
// Strict refuses bits that are left over, and the package itself would jump over line breaks.
func decodeBytes(text string) ([]byte, error) {
	if strings.ContainsAny(text, "\r\n") {
		return nil, errors.New("there is a line break in it")
	}
	return base64.RawURLEncoding.Strict().DecodeString(text)
}
