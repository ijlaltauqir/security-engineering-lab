// Package token checks tokens. A token (JWT, RFC 7519) is a text in which an identity provider says
// who somebody is, with a signature. Everybody can write such a text, so nothing in it is true before
// the signature is checked.
package token

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/policy"
)

const (
	maxTokenBytes = 8 << 10
	maxUserBytes  = 255 // from OpenID Connect

	// The clocks of two computers are never quite the same.
	leeway = 30 * time.Second
)

// Verifier checks the tokens of one provider that are made for us.
type Verifier struct {
	issuer      string
	audience    string
	algorithms  []string
	groupsClaim string
	keys        *source
}

// New makes a Verifier from checked settings. It has no keys before Run or the first token.
func New(cfg config.Tokens, log *slog.Logger) *Verifier {
	return &Verifier{
		issuer:      cfg.Issuer,
		audience:    cfg.Audience,
		algorithms:  cfg.Algorithms,
		groupsClaim: cfg.GroupsClaim,
		keys:        newSource(cfg, log),
	}
}

// Run keeps the keys of the provider fresh until ctx is over.
func (v *Verifier) Run(ctx context.Context) {
	v.keys.run(ctx)
}

// header says how the token is signed. It can also have a key in it ("jwk"), or an address with keys
// ("jku"). We do not read them: a key that comes with the token proves nothing.
type header struct {
	Algorithm string         `json:"alg"`
	KeyID     string         `json:"kid"`
	Type      string         `json:"typ"`
	Critical  jsontext.Value `json:"crit"`
}

// claims is what the provider says. A time is the number of seconds since 1970, also with a fraction.
type claims struct {
	Issuer    string   `json:"iss"`
	Audience  audience `json:"aud"`
	Subject   string   `json:"sub"`
	Nonce     string   `json:"nonce"`
	Expires   float64  `json:"exp"`
	NotBefore float64  `json:"nbf"`

	person policy.Person // the subject and his groups
}

// audience is a list, or only one text.
type audience []string

// UnmarshalJSON is called by the JSON package.
func (a *audience) UnmarshalJSON(data []byte) error {
	if data[0] == '"' {
		*a = make(audience, 1)
		return json.Unmarshal(data, &(*a)[0])
	}
	return json.Unmarshal(data, (*[]string)(a))
}

// Verify says who it is if everything is right. The errors are for the log, and not for the client.
func (v *Verifier) Verify(text string) (policy.Person, error) {
	said, err := v.read(text, v.audience)
	return said.person, err
}

// VerifyLogin checks an ID token. This is the answer of the provider to one login that we have sent to
// him with this nonce. So a token of another login is not good, also if everything else in it is right.
func (v *Verifier) VerifyLogin(text, clientID, nonce string) (policy.Person, error) {
	said, err := v.read(text, clientID)
	if err != nil {
		return policy.Person{}, err
	}
	// Who else is in the list could have got this token too, and we do not know him.
	if len(said.Audience) != 1 {
		return policy.Person{}, fmt.Errorf("the token is also for others: %.100q", said.Audience)
	}
	if nonce == "" || said.Nonce != nonce {
		return policy.Person{}, errors.New("the token is from another login (nonce)")
	}
	return said.person, nil
}

// read gives what the provider says to this audience. With an error, it gives nothing.
func (v *Verifier) read(text, audience string) (claims, error) {
	if len(text) > maxTokenBytes {
		return claims{}, fmt.Errorf("the token is larger than %d bytes", maxTokenBytes)
	}
	parts := strings.Split(text, ".")
	if len(parts) != 3 {
		return claims{}, fmt.Errorf("a signed token has 3 parts, and this has %d", len(parts))
	}
	var head header
	if err := decode(parts[0], &head); err != nil {
		return claims{}, fmt.Errorf("header: %w", err)
	}
	if err := v.checkHeader(head); err != nil {
		return claims{}, err
	}
	signer, err := v.keys.find(head.KeyID)
	if err != nil {
		return claims{}, fmt.Errorf("key %.60q: %w", head.KeyID, err)
	}
	if signer.algorithm != head.Algorithm {
		return claims{}, fmt.Errorf("key %.60q is for %s, and the token says %s",
			head.KeyID, signer.algorithm, head.Algorithm)
	}
	signature, err := decodeBytes(parts[2])
	if err != nil {
		return claims{}, fmt.Errorf("signature: %w", err)
	}
	if !signer.hasSigned(parts[0]+"."+parts[1], signature) {
		return claims{}, errors.New("the signature is wrong")
	}

	// From here on, the provider has said it. But maybe not to us, or not today.
	var said claims
	if err := decode(parts[1], &said); err != nil {
		return claims{}, fmt.Errorf("claims: %w", err)
	}
	if err := v.checkClaims(said, audience, time.Now()); err != nil {
		return claims{}, err
	}
	// The name of this claim is different at each provider, so it cannot be in the struct.
	var all map[string]jsontext.Value
	if err := decode(parts[1], &all); err != nil {
		return claims{}, fmt.Errorf("claims: %w", err)
	}
	said.person = readPerson(said.Subject, all[v.groupsClaim])
	return said, nil
}

// readPerson gives no error if it cannot read the groups. Some providers leave them out if somebody is in
// too many, and the rules know what to do with a person whose groups nobody knows.
func readPerson(user string, groups jsontext.Value) policy.Person {
	var names []string
	if err := json.Unmarshal(groups, &names); err != nil || names == nil {
		return policy.Person{User: user, GroupsUnknown: true}
	}
	return policy.Person{User: user, Groups: names}
}

func (v *Verifier) checkHeader(head header) error {
	// "none" means that there is no signature. And with "HS256", a library could take our public key
	// as the password of an HMAC, and everybody knows the public key.
	if !slices.Contains(v.algorithms, head.Algorithm) {
		return fmt.Errorf("the algorithm %.20q is not allowed", head.Algorithm)
	}
	if head.KeyID == "" {
		return errors.New("the token does not name its key (kid)")
	}
	// Who does not understand something in "crit" must refuse the token, and we understand nothing.
	if head.Critical != nil {
		return errors.New("the token has extensions (crit)")
	}
	// Providers sign other things with the same key, such as a "logout+jwt". This is no permission to
	// come in.
	switch strings.ToLower(head.Type) {
	case "", "jwt", "at+jwt", "application/at+jwt":
		return nil
	}
	return fmt.Errorf("the type %.20q is not for a login", head.Type)
}

func (v *Verifier) checkClaims(said claims, audience string, now time.Time) error {
	if said.Issuer != v.issuer {
		return fmt.Errorf("the token is from %.100q", said.Issuer)
	}
	// The same provider also makes tokens for other programs. Without this check, each of these
	// programs could come to us with the tokens of its users.
	if !slices.Contains(said.Audience, audience) {
		return fmt.Errorf("the token is for %.100q", said.Audience)
	}
	// With float64, a very large number cannot become a negative one.
	seconds := float64(now.UnixMilli()) / 1000
	// A token without "exp" has a 0 here. This is 1970, so it is over.
	if seconds >= said.Expires+leeway.Seconds() {
		return fmt.Errorf("the token is over since %.0f seconds", seconds-said.Expires)
	}
	if seconds < said.NotBefore-leeway.Seconds() {
		return fmt.Errorf("the token begins in %.0f seconds", said.NotBefore-seconds)
	}
	return checkUser(said.Subject)
}

// checkUser makes sure that the name can go into a header and is still the same there. HTTP removes
// spaces at the end, so "admin " would become "admin".
func checkUser(user string) error {
	if user == "" {
		return errors.New("the token does not say who it is for (sub)")
	}
	strange := strings.ContainsFunc(user, func(char rune) bool { return char < ' ' || char > '~' })
	if strange || strings.TrimSpace(user) != user || len(user) > maxUserBytes {
		return fmt.Errorf("the user %.100q does not fit into a header", user)
	}
	return nil
}

func decode(part string, into any) error {
	data, err := decodeBytes(part)
	if err != nil {
		return err
	}
	// Version 2 of the JSON package refuses the same name twice. With two "sub", we could see one
	// user, and the next program another one.
	return json.Unmarshal(data, into)
}
