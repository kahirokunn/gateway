// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package tokenexchange

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/jwtsvid"
	"github.com/spiffe/go-spiffe/v2/workloadapi"
)

const (
	grantType       = "urn:ietf:params:oauth:grant-type:token-exchange"
	accessTokenType = "urn:ietf:params:oauth:token-type:access_token" // #nosec G101 -- RFC 8693 type identifier
	assertionPrefix = "urn:ietf:params:oauth:client-assertion-type:"
	maxResponseSize = 1 << 20
)

var bearerToken = regexp.MustCompile(`^[a-zA-Z0-9._~+/-]+=*$`)

type client struct {
	binding      *Binding
	http         *http.Client
	signer       jose.Signer
	tokenFile    string
	workloadAddr string
}

func newSigner(key any, kid string) (jose.Signer, error) {
	var alg jose.SignatureAlgorithm
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 2048 {
			return nil, errors.New("RSA key must have at least 2048 bits")
		}
		alg = jose.RS256
	case *ecdsa.PrivateKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("expected a P-256 key")
		}
		alg = jose.ES256
	default:
		return nil, errors.New("expected an RSA or EC private key")
	}
	opts := new(jose.SignerOptions).WithType("client-authentication+jwt")
	if kid != "" {
		opts.WithHeader("kid", kid)
	}
	return jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
}

func newClient(b *Binding) (*client, error) {
	if err := b.Validate(); err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	c := &client{
		binding: b,
		http: &http.Client{
			Transport: tr, Timeout: 10 * time.Second,
			// Never forward either credential to a redirect target.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	switch b.Client.ClientAuthentication.Method {
	case Kubernetes:
		c.tokenFile = TokenDirectory + "/" + TokenFilename(b.Client.Issuer)
	case SPIFFE:
		c.workloadAddr = "unix://" + SPIFFEDirectory + "/socket"
	case PrivateKeyJWT:
		signer, err := b.signer()
		if err != nil {
			return nil, err
		}
		c.signer = signer
	case TLSClientAuth, SelfSignedTLSClientAuth:
		pair, err := tls.X509KeyPair(b.Credentials["tls.crt"], b.Credentials["tls.key"])
		if err != nil {
			return nil, err
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{pair}}
	}
	return c, nil
}

func (c *client) assertion(ctx context.Context) (string, error) {
	profile := &c.binding.Client
	auth := profile.ClientAuthentication
	switch auth.Method {
	case PrivateKeyJWT:
		now := time.Now()
		return jwt.Signed(c.signer).Claims(jwt.Claims{
			Issuer: profile.ClientID, Subject: profile.ClientID, Audience: jwt.Audience{profile.Issuer},
			IssuedAt: jwt.NewNumericDate(now), Expiry: jwt.NewNumericDate(now.Add(time.Minute)), ID: rand.Text(),
		}).Serialize()
	case Kubernetes:
		// Reopen the projected path so kubelet's atomic symlink swap is observed.
		token, err := os.ReadFile(c.tokenFile)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(token)), nil
	case SPIFFE:
		id, err := spiffeid.FromString(auth.SPIFFEID)
		if err != nil {
			return "", err
		}
		svid, err := workloadapi.FetchJWTSVID(ctx, jwtsvid.Params{Subject: id, Audience: profile.Issuer}, workloadapi.WithAddr(c.workloadAddr))
		if err != nil {
			return "", err
		}
		if svid.ID != id || len(svid.Audience) != 1 || svid.Audience[0] != profile.Issuer || !time.Now().Before(svid.Expiry) {
			return "", errors.New("unexpected or expired JWT-SVID")
		}
		return svid.Marshal(), nil
	default:
		return "", errors.New("invalid assertion method")
	}
}

func (c *client) exchange(ctx context.Context, subject string) (string, int) {
	b := c.binding
	profile := &b.Client
	scopes := make([]string, len(b.Request.Scopes))
	for i, s := range b.Request.Scopes {
		scopes[i] = string(s)
	}
	form := url.Values{
		"grant_type":           {grantType},
		"subject_token":        {subject},
		"subject_token_type":   {accessTokenType},
		"requested_token_type": {accessTokenType},
		"audience":             {b.Request.Audience},
		"scope":                {strings.Join(scopes, " ")},
	}
	auth := profile.ClientAuthentication
	if auth.Method != Basic && profile.ClientID != "" {
		form.Set("client_id", profile.ClientID)
	}
	switch auth.Method {
	case Post:
		form.Set("client_secret", string(b.Credentials["client-secret"]))
	case PrivateKeyJWT, Kubernetes, SPIFFE:
		assertion, err := c.assertion(ctx)
		if err != nil || assertion == "" {
			return "", http.StatusServiceUnavailable
		}
		assertionType := "jwt-bearer"
		if auth.Method == SPIFFE {
			assertionType = auth.AssertionType
		}
		form.Set("client_assertion_type", assertionPrefix+assertionType)
		form.Set("client_assertion", assertion)
	case TLSClientAuth, SelfSignedTLSClientAuth:
		leaf := c.http.Transport.(*http.Transport).TLSClientConfig.Certificates[0].Leaf
		if leaf == nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
			return "", http.StatusServiceUnavailable
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, profile.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", http.StatusBadGateway
	}
	if auth.Method == Basic {
		// RFC 6749 section 2.3.1 encodes each component before joining with ':'.
		value := url.QueryEscape(profile.ClientID) + ":" + url.QueryEscape(string(b.Credentials["client-secret"]))
		req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(value)))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return "", http.StatusGatewayTimeout
		}
		return "", http.StatusServiceUnavailable
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseSize+1))
	if err != nil || len(body) > maxResponseSize {
		return "", http.StatusBadGateway
	}
	var result struct {
		Error           string  `json:"error"`
		AccessToken     string  `json:"access_token"`
		IssuedTokenType string  `json:"issued_token_type"`
		TokenType       string  `json:"token_type"`
		Scope           *string `json:"scope"`
		ExpiresIn       *int64  `json:"expires_in"`
	}
	if json.Unmarshal(body, &result) != nil {
		return "", http.StatusBadGateway
	}
	if resp.StatusCode != http.StatusOK || result.Error != "" {
		switch result.Error {
		case "invalid_grant", "invalid_request", "invalid_token":
			return "", http.StatusUnauthorized
		case "invalid_target", "invalid_scope", "access_denied":
			return "", http.StatusForbidden
		default:
			return "", http.StatusBadGateway
		}
	}
	if result.IssuedTokenType != accessTokenType || !strings.EqualFold(result.TokenType, "Bearer") ||
		!bearerToken.MatchString(result.AccessToken) || (result.ExpiresIn != nil && *result.ExpiresIn <= 0) {
		return "", http.StatusBadGateway
	}
	if result.Scope != nil {
		for _, s := range strings.Split(*result.Scope, " ") {
			if !slices.Contains(scopes, s) {
				return "", http.StatusForbidden
			}
		}
	}
	return result.AccessToken, http.StatusOK
}
