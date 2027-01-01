package login

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ijlaltauqir/security-engineering-lab/projects/10-zerogate/internal/config"
)

const (
	maxAnswerBytes = 64 << 10
	answerTime     = 5 * time.Second
)

// ErrProvider means that the provider does not answer as it should. This is not the fault of the client.
var ErrProvider = errors.New("the provider gives no token")

// provider asks the identity provider directly, and not through the browser.
type provider struct {
	tokenURL string
	clientID string
	secret   string
	client   *http.Client
}

func newProvider(cfg config.Login) *provider {
	return &provider{
		tokenURL: cfg.TokenURL.String(),
		clientID: cfg.ClientID,
		secret:   cfg.Secret,
		client: &http.Client{
			Timeout: answerTime,
			// Like in the gate, no proxy from the variable HTTP_PROXY.
			Transport: &http.Transport{MaxResponseHeaderBytes: 64 << 10, DisableKeepAlives: true},
			// With a redirect, our secret and the code would go to somebody else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// redeem gives the code to the provider, and gets the ID token for it. The code came through the
// browser, where others could have seen it. So alone, it is worth nothing: the provider also wants the
// verifier, which only we know.
func (p *provider) redeem(ctx context.Context, code, verifier, callback string) (idToken string, err error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {callback},
		"code_verifier": {verifier},
	}
	if p.secret == "" {
		form.Set("client_id", p.clientID)
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	if p.secret != "" {
		// OAuth wants both of them escaped first (RFC 6749, 2.3.1). Otherwise, a ':' in the name or a
		// '%' in the secret would change what the provider reads.
		request.SetBasicAuth(url.QueryEscape(p.clientID), url.QueryEscape(p.secret))
	}

	answer, err := p.client.Do(request)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProvider, err)
	}
	defer answer.Body.Close()
	data, err := io.ReadAll(io.LimitReader(answer.Body, maxAnswerBytes+1))
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrProvider, err)
	}
	if len(data) > maxAnswerBytes {
		return "", fmt.Errorf("%w: the answer is larger than %d bytes", ErrProvider, maxAnswerBytes)
	}
	var said struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
	}
	// The body is never in a message, because there can be tokens in it.
	badJSON := json.Unmarshal(data, &said) != nil
	switch {
	case answer.StatusCode == http.StatusBadRequest && said.Error == "invalid_grant":
		// The code is too old, used already, or from a login of somebody else.
		return "", errors.New("the provider does not take the code")
	case answer.StatusCode != http.StatusOK:
		return "", fmt.Errorf("%w: status %d, %.60q", ErrProvider, answer.StatusCode, said.Error)
	case badJSON:
		return "", fmt.Errorf("%w: the answer is no correct JSON", ErrProvider)
	case said.IDToken == "":
		return "", fmt.Errorf("%w: there is no id_token in the answer", ErrProvider)
	}
	return said.IDToken, nil
}
