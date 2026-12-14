// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package v1alpha1

import gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

// TokenExchange requests a backend access token on behalf of the bearer of the incoming access token (RFC 8693).
type TokenExchange struct {
	// ClientRef names a tokenExchangeClients entry on the Gateway's effective EnvoyProxy.
	ClientRef TokenExchangeClientReference `json:"clientRef"`
	// Audience identifies the target service, for example inventory-service.
	// +kubebuilder:validation:MinLength=1
	Audience string `json:"audience"`
	// Scopes lists the permissions requested for this service, for example inventory:read.
	// +kubebuilder:validation:MinItems=1
	// +listType=set
	Scopes []TokenExchangeScope `json:"scopes"`
}

// TokenExchangeScope is one case-sensitive OAuth scope token (RFC 6749 section 3.3).
// +kubebuilder:validation:Pattern=`^[!#-\[\]-~]+$`
type TokenExchangeScope string

// TokenExchangeClientReference selects a Gateway-managed OAuth client.
type TokenExchangeClientReference struct {
	// Name identifies the client registration.
	Name gwapiv1.SectionName `json:"name"`
}

// TokenExchangeClient registers a client for the Gateway's token exchange sidecar.
// +kubebuilder:validation:XValidation:rule="!(self.clientAuthentication.method in ['private_key_jwt','kubernetes_service_account','spiffe_jwt_svid']) || has(self.issuer)",message="issuer is required for JWT client authentication"
// +kubebuilder:validation:XValidation:rule="self.clientAuthentication.method == 'none' || has(self.clientID)",message="clientID is required for authenticated clients"
type TokenExchangeClient struct {
	// Name is referenced by HTTPRouteFilter within this proxy.
	Name gwapiv1.SectionName `json:"name"`
	// TokenEndpoint is the HTTPS URL where the Gateway exchanges the subject token.
	// +kubebuilder:validation:Pattern=`^https://[^/?#@]+(/[^#]*)?$`
	TokenEndpoint string `json:"tokenEndpoint"`
	// Issuer is the authorization server's issuer URL, the sole audience for client assertions.
	// +optional
	// +kubebuilder:validation:Pattern=`^https://[^/?#@]+(/[^?#]*)?$`
	Issuer string `json:"issuer,omitempty"`
	// ClientID is the OAuth client that requests the exchange.
	// +optional
	// +kubebuilder:validation:MinLength=1
	ClientID string `json:"clientID,omitempty"`
	// ClientAuthentication authenticates the Gateway to the authorization server.
	ClientAuthentication TokenExchangeClientAuthentication `json:"clientAuthentication"`
	// AllowedRequests authorizes a filter only if one entry covers its namespace, audience and all requested scopes.
	// +kubebuilder:validation:MinItems=1
	AllowedRequests []AllowedTokenExchangeRequest `json:"allowedRequests"`
}

// AllowedTokenExchangeRequest permits a namespace to request a subset of the scopes for one audience.
type AllowedTokenExchangeRequest struct {
	// Namespace owns the HTTPRouteFilter.
	Namespace gwapiv1.Namespace `json:"namespace"`
	// Audience is the exact backend service identifier.
	// +kubebuilder:validation:MinLength=1
	Audience string `json:"audience"`
	// Scopes is the set of permitted scope tokens.
	// +kubebuilder:validation:MinItems=1
	// +listType=set
	Scopes []TokenExchangeScope `json:"scopes"`
}

// TokenExchangeClientAuthentication selects exactly one client authentication method.
// +kubebuilder:validation:XValidation:rule="has(self.secretRef) == (self.method in ['client_secret_basic','client_secret_post','private_key_jwt','tls_client_auth','self_signed_tls_client_auth'])",message="secretRef is required only for a client secret, signing key, or TLS certificate"
// +kubebuilder:validation:XValidation:rule="has(self.spiffeID) == (self.method == 'spiffe_jwt_svid') && has(self.assertionType) == (self.method == 'spiffe_jwt_svid')",message="spiffeID and assertionType are required only for spiffe_jwt_svid"
type TokenExchangeClientAuthentication struct {
	// Method selects how the Gateway authenticates. Unauthenticated exchange requires an explicit none.
	// +kubebuilder:validation:Enum=client_secret_basic;client_secret_post;private_key_jwt;tls_client_auth;self_signed_tls_client_auth;kubernetes_service_account;spiffe_jwt_svid;none
	Method string `json:"method"`
	// SecretRef names a Secret in the registering EnvoyProxy's namespace.
	// Use client-secret for Basic or POST, private-key (PEM) and optional key-id for
	// private_key_jwt, or tls.crt and tls.key for mutual TLS.
	// +optional
	SecretRef *TokenExchangeSecretReference `json:"secretRef,omitempty"`
	// SPIFFEID selects the Gateway identity from the local Workload API.
	// +optional
	// +kubebuilder:validation:Pattern=`^spiffe://.+$`
	SPIFFEID string `json:"spiffeID,omitempty"`
	// AssertionType selects the client_assertion_type suffix for a JWT-SVID.
	// +optional
	// +kubebuilder:validation:Enum=jwt-bearer;jwt-spiffe
	AssertionType string `json:"assertionType,omitempty"`
}

// TokenExchangeSecretReference references a local Secret.
type TokenExchangeSecretReference struct {
	// Name of the credential Secret.
	Name gwapiv1.ObjectName `json:"name"`
}
