// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package gatewayapi

import (
	"encoding/json"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	"github.com/envoyproxy/gateway/internal/gatewayapi/resource"
	"github.com/envoyproxy/gateway/internal/ir"
	"github.com/envoyproxy/gateway/internal/logging"
	"github.com/envoyproxy/gateway/internal/tokenexchange"
)

func TestTokenExchangeBinding(t *testing.T) {
	tr := &Translator{TranslatorContext: &TranslatorContext{}, Logger: logging.DefaultLogger(io.Discard, egv1a1.LogLevelInfo)}
	ep := &egv1a1.EnvoyProxy{ObjectMeta: metav1.ObjectMeta{Namespace: "admin", Name: "class"}}
	const testEndpoint = "https://as.example.org/token"
	ep.Spec.TokenExchangeClients = []egv1a1.TokenExchangeClient{{
		Name: "client", ClientID: "gateway", TokenEndpoint: testEndpoint,
		ClientAuthentication: egv1a1.TokenExchangeClientAuthentication{Method: tokenexchange.Basic, SecretRef: &egv1a1.TokenExchangeSecretReference{Name: "credentials"}},
		AllowedRequests: []egv1a1.AllowedTokenExchangeRequest{
			{Namespace: "order", Audience: "inventory", Scopes: []egv1a1.TokenExchangeScope{"read"}},
			{Namespace: "order", Audience: "inventory", Scopes: []egv1a1.TokenExchangeScope{"reserve"}},
		},
	}}
	gateway := &GatewayContext{Gateway: &gwapiv1.Gateway{ObjectMeta: metav1.ObjectMeta{Name: "gw", Namespace: "tenant"}}, envoyProxy: ep.DeepCopy(), gatewayEnvoyProxy: &egv1a1.EnvoyProxy{}}
	gateway.envoyProxy.Namespace = "tenant"
	parent := &RouteParentContext{listeners: []*ListenerContext{{gateway: gateway}}}
	xds := &ir.Xds{}
	snapshots := resource.XdsIRMap{tr.getIRKey(gateway.Gateway): xds}
	secret := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Namespace: "admin", Name: "credentials"}, Data: map[string][]byte{"client-secret": []byte("original"), "unused": []byte("other")}}
	tenantSecret := secret.DeepCopy()
	tenantSecret.Namespace = "tenant"
	tenantSecret.Data["client-secret"] = []byte("tenant-value")
	tr.SetSecrets([]*corev1.Secret{secret, tenantSecret})

	hrf := &egv1a1.HTTPRouteFilter{ObjectMeta: metav1.ObjectMeta{Namespace: "order", Name: "read"}}
	req := &egv1a1.TokenExchange{ClientRef: egv1a1.TokenExchangeClientReference{Name: "client"}, Audience: "inventory", Scopes: []egv1a1.TokenExchangeScope{"read"}}
	hrf.Spec.CredentialInjection = &egv1a1.HTTPCredentialInjectionFilter{Overwrite: new(true), Credential: egv1a1.InjectedCredential{TokenExchange: req}}
	resources := &resource.Resources{EnvoyProxyForGatewayClass: ep, HTTPRouteFilters: []*egv1a1.HTTPRouteFilter{hrf}}
	route := &HTTPRouteContext{HTTPRoute: &gwapiv1.HTTPRoute{ObjectMeta: metav1.ObjectMeta{Namespace: "order"}}}
	filter := gwapiv1.HTTPRouteFilter{Type: gwapiv1.HTTPRouteFilterExtensionRef, ExtensionRef: &gwapiv1.LocalObjectReference{Group: egv1a1.GroupName, Kind: "HTTPRouteFilter", Name: "read"}}
	ctx, errs := tr.ProcessHTTPFilters(parent, route, []gwapiv1.HTTPRouteFilter{filter}, 0, resources, snapshots)
	require.Empty(t, errs)
	id := ctx.TokenExchangeID
	require.NotEmpty(t, id)
	require.Equal(t, id, buildDestinationFilters(ctx).TokenExchangeID)
	var binding tokenexchange.Binding
	require.NoError(t, json.Unmarshal(xds.TokenExchangeBindings[id], &binding))
	require.Equal(t, map[string][]byte{"client-secret": []byte("original")}, binding.Credentials)
	redacted, err := json.Marshal(xds)
	require.NoError(t, err)
	require.NotContains(t, string(redacted), "b3JpZ2luYWw=")
	secret.Data["client-secret"] = []byte("rotated")
	next, err := tr.bindTokenExchange(hrf, parent, resources, snapshots)
	require.NoError(t, err)
	require.Equal(t, id, next)
	require.NoError(t, json.Unmarshal(xds.TokenExchangeBindings[id], &binding))
	require.Equal(t, "rotated", string(binding.Credentials["client-secret"]))

	require.Error(t, ctx.exchangeConflict(&ir.DestinationFilters{RemoveRequestHeaders: []string{"AUTHORIZATION"}}))
	ctx.Mirrors = []*ir.MirrorPolicy{{}}
	require.Error(t, ctx.exchangeConflict(nil))
	ctx, errs = tr.ProcessHTTPFilters(parent, route, []gwapiv1.HTTPRouteFilter{filter, filter}, 0, resources, snapshots)
	require.NotEmpty(t, errs)
	require.Equal(t, uint32(500), *ctx.DirectResponse.StatusCode)
	for _, tc := range []struct {
		name   string
		change func(*egv1a1.HTTPRouteFilter)
	}{
		{"another namespace", func(h *egv1a1.HTTPRouteFilter) { h.Namespace = "other" }},
		{"another audience", func(h *egv1a1.HTTPRouteFilter) {
			h.Spec.CredentialInjection.Credential.TokenExchange.Audience = "billing"
		}},
		{"joining permissions", func(h *egv1a1.HTTPRouteFilter) {
			h.Spec.CredentialInjection.Credential.TokenExchange.Scopes = []egv1a1.TokenExchangeScope{"read", "reserve"}
		}},
		{"missing registration", func(h *egv1a1.HTTPRouteFilter) {
			h.Spec.CredentialInjection.Credential.TokenExchange.ClientRef.Name = "unknown"
		}},
		{"no overwrite", func(h *egv1a1.HTTPRouteFilter) { h.Spec.CredentialInjection.Overwrite = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			invalid := hrf.DeepCopy()
			tc.change(invalid)
			_, err := tr.bindTokenExchange(invalid, parent, resources, snapshots)
			require.Error(t, err)
		})
	}
	tr.SetSecrets([]*corev1.Secret{tenantSecret})
	_, err = tr.bindTokenExchange(hrf, parent, resources, snapshots)
	require.Error(t, err)
}
