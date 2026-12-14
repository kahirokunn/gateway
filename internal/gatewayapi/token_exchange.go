// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package gatewayapi

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	"github.com/envoyproxy/gateway/internal/gatewayapi/resource"
	"github.com/envoyproxy/gateway/internal/ir"
	"github.com/envoyproxy/gateway/internal/tokenexchange"
)

func (t *Translator) bindTokenExchange(hrf *egv1a1.HTTPRouteFilter, parent *RouteParentContext, resources *resource.Resources, xdsIR resource.XdsIRMap) (string, error) {
	injection := hrf.Spec.CredentialInjection
	if injection.Overwrite == nil || !*injection.Overwrite || (injection.Header != nil && !strings.EqualFold(*injection.Header, "Authorization")) {
		return "", errors.New("tokenExchange requires overwrite: true and the Authorization header")
	}
	gw := parent.GetGateway()
	if t.RunningOnHost || t.InfraRemotelyManaged || gw == nil || gw.envoyProxy == nil || xdsIR[t.getIRKey(gw.Gateway)] == nil {
		return "", errors.New("tokenExchange requires a managed Kubernetes Gateway with an EnvoyProxy")
	}
	req := injection.Credential.TokenExchange
	client := exchangeClient(gw.envoyProxy, req)
	if client == nil {
		return "", fmt.Errorf("unknown tokenExchange client %q", req.ClientRef.Name)
	}
	binding := tokenexchange.Binding{Client: *client, Namespace: hrf.Namespace, Request: *req}
	// Include the complete public configuration so independently delivered SDS
	// and RDS changes cannot cause an old route to use a different registration.
	registration := gw.gatewayEnvoyProxy
	if exchangeClient(registration, req) == nil {
		registration = resources.EnvoyProxyForGatewayClass
	}
	if exchangeClient(registration, req) == nil {
		return "", errors.New("tokenExchange client must be registered on an EnvoyProxy")
	}
	public, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	id := fmt.Sprintf("%x", sha256.Sum256(append(public, registration.Namespace...)))
	auth := client.ClientAuthentication
	if auth.SecretRef != nil {
		secret := t.GetSecret(registration.Namespace, string(auth.SecretRef.Name))
		if secret == nil {
			return "", fmt.Errorf("Secret for tokenExchange client %q not found", client.Name)
		}
		var keys []string
		switch auth.Method {
		case tokenexchange.Basic, tokenexchange.Post:
			keys = []string{"client-secret"}
		case tokenexchange.PrivateKeyJWT:
			keys = []string{"private-key", "key-id"}
		case tokenexchange.TLSClientAuth, tokenexchange.SelfSignedTLSClientAuth:
			keys = []string{"tls.crt", "tls.key"}
		}
		binding.Credentials = make(map[string][]byte)
		for _, key := range keys {
			binding.Credentials[key] = secret.Data[key]
		}
	}
	if err := binding.Validate(); err != nil {
		return "", err
	}
	data, err := json.Marshal(binding)
	if err != nil {
		return "", err
	}
	xds := xdsIR[t.getIRKey(gw.Gateway)]
	if xds.TokenExchangeBindings == nil {
		xds.TokenExchangeBindings = make(map[string]ir.PrivateBytes)
	}
	xds.TokenExchangeBindings[id] = data
	return id, nil
}

func exchangeClient(ep *egv1a1.EnvoyProxy, req *egv1a1.TokenExchange) *egv1a1.TokenExchangeClient {
	if ep != nil {
		for i := range ep.Spec.TokenExchangeClients {
			if ep.Spec.TokenExchangeClients[i].Name == req.ClientRef.Name {
				return &ep.Spec.TokenExchangeClients[i]
			}
		}
	}
	return nil
}

func changesAuthorization(added []ir.AddHeader, removed []string, credential *ir.CredentialInjection) bool {
	if credential != nil && (credential.Header == nil || *credential.Header == "" || strings.EqualFold(*credential.Header, "authorization")) {
		return true
	}
	for _, h := range added {
		if strings.EqualFold(h.Name, "authorization") {
			return true
		}
	}
	for _, h := range removed {
		if strings.EqualFold(h, "authorization") {
			return true
		}
	}
	return false
}

func (f *HTTPFiltersContext) exchangeConflict(backend *ir.DestinationFilters) error {
	if f.TokenExchangeID == "" && (backend == nil || backend.TokenExchangeID == "") {
		return nil
	}
	if len(f.Mirrors) > 0 || f.RedirectResponse != nil || f.DirectResponse != nil {
		return errors.New("tokenExchange cannot be used with mirroring, redirects or direct responses")
	}
	if changesAuthorization(f.AddRequestHeaders, f.RemoveRequestHeaders, f.CredentialInjection) ||
		(backend != nil && changesAuthorization(backend.AddRequestHeaders, backend.RemoveRequestHeaders, backend.CredentialInjection)) {
		return errors.New("tokenExchange cannot be combined with another Authorization header modification")
	}
	return nil
}
