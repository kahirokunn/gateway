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
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/spiffe/go-spiffe/v2/proto/spiffe/workload"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
)

func testBinding(endpoint, method string) *Binding {
	return &Binding{
		Namespace: "order",
		Client: egv1a1.TokenExchangeClient{
			Name: "exchange", ClientID: "gateway", Issuer: "https://issuer.example.org", TokenEndpoint: endpoint,
			ClientAuthentication: egv1a1.TokenExchangeClientAuthentication{Method: method},
			AllowedRequests:      []egv1a1.AllowedTokenExchangeRequest{{Namespace: "order", Audience: "inventory", Scopes: []egv1a1.TokenExchangeScope{"read", "reserve"}}},
		},
		Request: egv1a1.TokenExchange{ClientRef: egv1a1.TokenExchangeClientReference{Name: "exchange"}, Audience: "inventory", Scopes: []egv1a1.TokenExchangeScope{"read"}},
	}
}

func check(t *testing.T, s *server, headers ...string) *authv3.CheckResponse {
	t.Helper()
	m := &corev3.HeaderMap{}
	for _, v := range headers {
		m.Headers = append(m.Headers, &corev3.HeaderValue{Key: "Authorization", RawValue: []byte(v)})
	}
	r, err := s.Check(t.Context(), &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		ContextExtensions: map[string]string{BindingKey: "route"},
		Request:           &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{HeaderMap: m}},
	}})
	require.NoError(t, err)
	return r
}

func install(t *testing.T, s *server, b *Binding, as *httptest.Server) *client {
	t.Helper()
	data, err := json.Marshal(map[string]*Binding{"route": b})
	require.NoError(t, err)
	require.NoError(t, s.replace(data))
	c := (*s.active.Load())["route"]
	tr := c.http.Transport.(*http.Transport)
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tr.TLSClientConfig.RootCAs = x509.NewCertPool()
	tr.TLSClientConfig.RootCAs.AddCert(as.Certificate())
	return c
}

const success = `{"access_token":"backend-token","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","scope":"read","expires_in":300}`

func TestExchangeClientAuthentication(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	for _, method := range []string{Basic, Post, PrivateKeyJWT, TLSClientAuth, SelfSignedTLSClientAuth, None} {
		t.Run(method, func(t *testing.T) {
			as := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, http.MethodPost, r.Method)
				assert.NoError(t, r.ParseForm())
				f := r.PostForm
				assert.Equal(t, grantType, f.Get("grant_type"))
				assert.Equal(t, "caller", f.Get("subject_token"))
				assert.Equal(t, accessTokenType, f.Get("subject_token_type"))
				assert.Equal(t, accessTokenType, f.Get("requested_token_type"))
				assert.Equal(t, "inventory", f.Get("audience"))
				assert.Equal(t, "read", f.Get("scope"))
				if method != Basic {
					assert.Equal(t, "gateway", f.Get("client_id"))
					assert.Empty(t, r.Header.Get("Authorization"))
				}
				switch method {
				case Basic:
					id, secret, ok := r.BasicAuth()
					assert.True(t, ok)
					assert.Equal(t, "id%3Ax", id)
					assert.Equal(t, "a%2Bb+c", secret)
					assert.Empty(t, f.Get("client_secret"))
				case Post:
					assert.Equal(t, "a+b c", f.Get("client_secret"))
				case PrivateKeyJWT:
					assert.Equal(t, assertionPrefix+"jwt-bearer", f.Get("client_assertion_type"))
					token, parseErr := jwt.ParseSigned(f.Get("client_assertion"), []jose.SignatureAlgorithm{jose.ES256})
					if !assert.NoError(t, parseErr) {
						return
					}
					assert.Equal(t, "key-1", token.Headers[0].KeyID)
					var claims jwt.Claims
					assert.NoError(t, token.Claims(&key.PublicKey, &claims))
					assert.NoError(t, claims.Validate(jwt.Expected{Issuer: "gateway", Subject: "gateway", AnyAudience: jwt.Audience{"https://issuer.example.org"}, Time: time.Now()}))
					assert.NotEmpty(t, claims.ID)
					assert.NotNil(t, claims.Expiry)
				case TLSClientAuth, SelfSignedTLSClientAuth:
					assert.Len(t, r.TLS.PeerCertificates, 1)
				case None:
					assert.Empty(t, f.Get("client_secret"))
					assert.Empty(t, f.Get("client_assertion"))
					assert.Empty(t, r.TLS.PeerCertificates)
				}
				fmt.Fprint(w, success)
			}))
			as.TLS = &tls.Config{ClientAuth: tls.RequestClientCert, MinVersion: tls.VersionTLS12}
			as.StartTLS()
			defer as.Close()
			b := testBinding(as.URL, method)
			if method != None {
				b.Client.ClientAuthentication.SecretRef = &egv1a1.TokenExchangeSecretReference{Name: "credentials"}
			}
			switch method {
			case Basic, Post:
				b.Credentials = map[string][]byte{"client-secret": []byte("a+b c")}
				if method == Basic {
					b.Client.ClientID = "id:x"
				}
			case PrivateKeyJWT:
				b.Credentials = map[string][]byte{"private-key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), "key-id": []byte("key-1")}
			case TLSClientAuth, SelfSignedTLSClientAuth:
				cert := as.TLS.Certificates[0]
				priv, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
				require.NoError(t, err)
				b.Credentials = map[string][]byte{"tls.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), "tls.key": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})}
			}
			s := &server{}
			install(t, s, b, as)
			ok := check(t, s, "bEaReR caller").GetOkResponse()
			require.Len(t, ok.GetHeaders(), 1)
			assert.Equal(t, "authorization", ok.Headers[0].Header.Key)
			assert.Equal(t, "Bearer backend-token", ok.Headers[0].Header.Value)
			assert.Equal(t, corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD, ok.Headers[0].AppendAction)
		})
	}
}

func TestExchangeFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   int
	}{
		{"redirect", 302, "", 502},
		{"bad subject", 400, `{"error":"invalid_grant","error_description":"sensitive"}`, 401},
		{"backend scope refused", 400, `{"error":"invalid_scope"}`, 403},
		{"bad client", 401, `{"error":"invalid_client"}`, 502},
		{"malformed", 200, "{}", 502},
		{"invalid header", 200, `{"access_token":"bad\nheader","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer"}`, 502},
		{"unexpected grant", 200, `{"access_token":"other","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","scope":"read write"}`, 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			as := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "/", r.URL.Path)
				w.Header().Set("Location", "/redirected")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer as.Close()
			s := &server{}
			install(t, s, testBinding(as.URL, None), as)
			r := check(t, s, "Bearer caller")
			require.Nil(t, r.GetOkResponse())
			assert.Equal(t, tc.want, int(r.GetDeniedResponse().GetStatus().GetCode()))
			assert.Empty(t, r.GetDeniedResponse().GetBody())
		})
	}
}

func TestRotationAndWithdrawal(t *testing.T) {
	as := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.FormValue("client_secret") != "current" {
			w.WriteHeader(401)
			return
		}
		fmt.Fprint(w, success)
	}))
	defer as.Close()
	s := &server{}
	b := testBinding(as.URL, Post)
	b.Client.ClientAuthentication.SecretRef = &egv1a1.TokenExchangeSecretReference{Name: "client"}
	b.Credentials = map[string][]byte{"client-secret": []byte("previous")}
	install(t, s, b, as)
	require.NotNil(t, check(t, s, "Bearer caller").GetDeniedResponse())
	b.Credentials["client-secret"] = []byte("current")
	install(t, s, b, as)
	require.NotNil(t, check(t, s, "Bearer caller").GetOkResponse())
	for _, headers := range [][]string{nil, {"Basic caller"}, {"Bearer "}, {"Bearer a,b"}, {"Bearer a", "Bearer b"}} {
		assert.Equal(t, 401, int(check(t, s, headers...).GetDeniedResponse().GetStatus().GetCode()))
	}
	require.NoError(t, s.replace(nil))
	assert.Equal(t, 503, int(check(t, s, "Bearer caller").GetDeniedResponse().GetStatus().GetCode()))
}

type workloadServer struct {
	workload.UnimplementedSpiffeWorkloadAPIServer
	signer jose.Signer
}

func (s *workloadServer) FetchJWTSVID(_ context.Context, req *workload.JWTSVIDRequest) (*workload.JWTSVIDResponse, error) {
	token, err := jwt.Signed(s.signer).Claims(jwt.Claims{Subject: req.SpiffeId, Audience: req.Audience, Expiry: jwt.NewNumericDate(time.Now().Add(time.Minute)), ID: rand.Text()}).Serialize()
	return &workload.JWTSVIDResponse{Svids: []*workload.JWTSVID{{SpiffeId: req.SpiffeId, Svid: token}}}, err
}

func TestGatewayWorkloadAssertions(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key}, new(jose.SignerOptions).WithHeader("kid", "1"))
	require.NoError(t, err)
	socket := filepath.Join(t.TempDir(), "s")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	g := grpc.NewServer()
	workload.RegisterSpiffeWorkloadAPIServer(g, &workloadServer{signer: signer})
	go func() { _ = g.Serve(listener) }()
	defer g.Stop()
	for _, profile := range []string{"service-account", "jwt-spiffe", "jwt-bearer"} {
		t.Run(profile, func(t *testing.T) {
			const id = "spiffe://example.org/ns/eg/sa/gateway"
			assertions := make(chan string, 2)
			as := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				assert.Equal(t, "caller", r.FormValue("subject_token"))
				typ := profile
				if profile == "service-account" {
					typ = "jwt-bearer"
				}
				assert.Equal(t, assertionPrefix+typ, r.FormValue("client_assertion_type"))
				assertions <- r.FormValue("client_assertion")
				fmt.Fprint(w, success)
			}))
			defer as.Close()
			s := &server{}
			b := testBinding(as.URL, Kubernetes)
			if profile != "service-account" {
				b.Client.ClientAuthentication = egv1a1.TokenExchangeClientAuthentication{Method: SPIFFE, AssertionType: profile, SPIFFEID: id}
			}
			c := install(t, s, b, as)
			c.workloadAddr = "unix://" + socket
			c.tokenFile = filepath.Join(t.TempDir(), "jwt")
			for _, value := range []string{"pod-first", "pod-second"} {
				require.NoError(t, os.WriteFile(c.tokenFile, []byte(value), 0o600))
				require.NotNil(t, check(t, s, "Bearer caller").GetOkResponse())
			}
			first, second := <-assertions, <-assertions
			assert.NotEqual(t, first, second)
			if profile == "service-account" {
				assert.Equal(t, "pod-first", first)
				assert.Equal(t, "pod-second", second)
				require.NoError(t, os.Remove(c.tokenFile))
				require.NotNil(t, check(t, s, "Bearer caller").GetDeniedResponse())
			} else {
				tok, err := jwt.ParseSigned(second, []jose.SignatureAlgorithm{jose.ES256})
				require.NoError(t, err)
				var claims jwt.Claims
				require.NoError(t, tok.Claims(&key.PublicKey, &claims))
				assert.Equal(t, id, claims.Subject)
				assert.Equal(t, jwt.Audience{b.Client.Issuer}, claims.Audience)
			}
		})
	}
}
