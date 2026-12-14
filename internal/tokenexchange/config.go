// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

// Package tokenexchange implements the Gateway-local RFC 8693 exchange client.
package tokenexchange

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/spiffe/go-spiffe/v2/spiffeid"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
)

const (
	SecretName      = "envoy-gateway/token-exchange"
	BindingKey      = "token-exchange-id"
	SocketDirectory = "/var/run/eg-token-exchange"
	SocketPath      = SocketDirectory + "/auth.sock"
	TokenDirectory  = "/var/run/secrets/eg-token-exchange" // #nosec G101 -- projected volume path
	SPIFFEDirectory = "/run/secrets/workload-spiffe-uds"

	Basic                   = "client_secret_basic"
	Post                    = "client_secret_post"
	PrivateKeyJWT           = "private_key_jwt"
	TLSClientAuth           = "tls_client_auth"
	SelfSignedTLSClientAuth = "self_signed_tls_client_auth"
	Kubernetes              = "kubernetes_service_account"
	SPIFFE                  = "spiffe_jwt_svid"
	None                    = "none"
)

// Binding is transported only inside an SDS GenericSecret. The route carries
// its ID so a request cannot supply an endpoint or override individual scopes.
type Binding struct {
	Client      egv1a1.TokenExchangeClient
	Namespace   string
	Request     egv1a1.TokenExchange
	Credentials map[string][]byte
}

// TokenFilename keeps distinct audiences separate without using URLs as paths.
func TokenFilename(issuer string) string {
	sum := sha256.Sum256([]byte(issuer))
	return hex.EncodeToString(sum[:])
}

var scopePattern = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)

func validURL(raw string, issuer bool) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Contains(raw, "#") {
		return false
	}
	return !issuer || (!u.ForceQuery && u.RawQuery == "")
}

func (b *Binding) permitted() bool {
	if b.Namespace == "" || b.Client.Name == "" || b.Request.ClientRef.Name != b.Client.Name || b.Request.Audience == "" || len(b.Request.Scopes) == 0 {
		return false
	}
	for _, rule := range b.Client.AllowedRequests {
		if string(rule.Namespace) != b.Namespace || rule.Audience != b.Request.Audience {
			continue
		}
		ok := true
		for _, scope := range b.Request.Scopes {
			if !scopePattern.MatchString(string(scope)) || !slices.Contains(rule.Scopes, scope) {
				ok = false
				break
			}
		}
		if ok {
			return true
		}
	}
	return false
}

// Validate also runs on the receiving side before an SDS update becomes usable.
func (b *Binding) Validate() error {
	if !b.permitted() {
		return errors.New("token exchange is not permitted for this namespace, audience and scope set")
	}
	c := &b.Client
	a := c.ClientAuthentication
	if !validURL(c.TokenEndpoint, false) {
		return errors.New("tokenEndpoint must be an HTTPS URL without userinfo or fragment")
	}
	if c.ClientID == "" && a.Method != None {
		return errors.New("clientID is required")
	}
	needsSecret := a.Method == Basic || a.Method == Post || a.Method == PrivateKeyJWT || a.Method == TLSClientAuth || a.Method == SelfSignedTLSClientAuth
	if needsSecret != (a.SecretRef != nil) || (!needsSecret && len(b.Credentials) != 0) {
		return errors.New("invalid secretRef for client authentication method")
	}
	if a.Method != SPIFFE && (a.SPIFFEID != "" || a.AssertionType != "") {
		return errors.New("unexpected SPIFFE settings")
	}
	if a.Method == PrivateKeyJWT || a.Method == Kubernetes || a.Method == SPIFFE {
		if !validURL(c.Issuer, true) {
			return errors.New("JWT client authentication requires an HTTPS issuer")
		}
	}
	switch a.Method {
	case Basic, Post:
		if len(b.Credentials["client-secret"]) == 0 {
			return errors.New("missing client-secret")
		}
	case PrivateKeyJWT:
		_, err := b.signer()
		return err
	case TLSClientAuth, SelfSignedTLSClientAuth:
		cert, err := tls.X509KeyPair(b.Credentials["tls.crt"], b.Credentials["tls.key"])
		if err != nil {
			return errors.New("invalid client certificate or private key")
		}
		if a.Method == SelfSignedTLSClientAuth {
			leaf := cert.Leaf
			if leaf == nil || leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
				return errors.New("client certificate must be self-signed")
			}
		}
	case SPIFFE:
		if _, err := spiffeid.FromString(a.SPIFFEID); err != nil || (a.AssertionType != "jwt-bearer" && a.AssertionType != "jwt-spiffe") {
			return errors.New("invalid SPIFFE ID or assertion type")
		}
	case Kubernetes, None:
	default:
		return fmt.Errorf("unsupported token exchange client authentication method %q", a.Method)
	}
	return nil
}

func (b *Binding) signer() (jose.Signer, error) {
	block, _ := pem.Decode(b.Credentials["private-key"])
	if block == nil {
		return nil, errors.New("missing PEM private-key")
	}
	var key any
	var err error
	switch block.Type {
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, errors.New("invalid private-key")
	}
	return newSigner(key, string(b.Credentials["key-id"]))
}
