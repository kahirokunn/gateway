// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package translator

import (
	"encoding/json"
	"slices"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extauthv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	matcherv3 "github.com/envoyproxy/go-control-plane/envoy/type/matcher/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/types/known/anypb"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/envoyproxy/gateway/internal/ir"
	"github.com/envoyproxy/gateway/internal/tokenexchange"
	"github.com/envoyproxy/gateway/internal/utils/proto"
	"github.com/envoyproxy/gateway/internal/xds/types"
)

const tokenExchangeFilterName = "envoy-gateway.token_exchange"

func init() { registerHTTPFilter(&tokenExchangeFilter{}) }

type tokenExchangeFilter struct{}

func usesExchange(route *ir.HTTPRoute) bool {
	if route.TokenExchangeID != "" {
		return true
	}
	if route.Destination == nil {
		return false
	}
	return slices.ContainsFunc(route.Destination.Settings, func(ds *ir.DestinationSetting) bool {
		return ds.Filters != nil && ds.Filters.TokenExchangeID != ""
	})
}

func (*tokenExchangeFilter) patchHCM(mgr *hcmv3.HttpConnectionManager, listener *ir.HTTPListener) error {
	if !slices.ContainsFunc(listener.Routes, usesExchange) || hcmContainsFilter(mgr, tokenExchangeFilterName) {
		return nil
	}
	config, err := proto.ToAnyWithValidation(&extauthv3.ExtAuthz{
		TransportApiVersion: corev3.ApiVersion_V3,
		Services: &extauthv3.ExtAuthz_GrpcService{GrpcService: &corev3.GrpcService{
			TargetSpecifier: &corev3.GrpcService_EnvoyGrpc_{EnvoyGrpc: &corev3.GrpcService_EnvoyGrpc{ClusterName: tokenExchangeFilterName}},
			Timeout:         durationpb.New(11 * time.Second),
		}},
		StatusOnError: &typev3.HttpStatus{Code: typev3.StatusCode_ServiceUnavailable},
		AllowedHeaders: &matcherv3.ListStringMatcher{Patterns: []*matcherv3.StringMatcher{{
			MatchPattern: &matcherv3.StringMatcher_Exact{Exact: "authorization"},
			IgnoreCase:   true,
		}}},
		EncodeRawHeaders:  true,
		ValidateMutations: true,
	})
	if err != nil {
		return err
	}
	mgr.HttpFilters = append(mgr.HttpFilters, &hcmv3.HttpFilter{
		Name:       tokenExchangeFilterName,
		Disabled:   true,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: config},
	})
	return nil
}

func exchangeSettings(id string) *extauthv3.ExtAuthzPerRoute {
	return &extauthv3.ExtAuthzPerRoute{Override: &extauthv3.ExtAuthzPerRoute_CheckSettings{
		CheckSettings: &extauthv3.CheckSettings{ContextExtensions: map[string]string{tokenexchange.BindingKey: id}},
	}}
}

func (*tokenExchangeFilter) patchRoute(route *routev3.Route, r *ir.HTTPRoute, _ *ir.HTTPListener) error {
	if r.TokenExchangeID != "" {
		if err := enableFilterOnRoute(route, tokenExchangeFilterName, exchangeSettings(r.TokenExchangeID)); err != nil {
			return err
		}
	}
	if r.Destination == nil {
		return nil
	}
	// Envoy merges check settings from least to most specific. Reusing one
	// extension key lets the selected weighted cluster override the rule once.
	for _, ds := range r.Destination.Settings {
		if ds.Filters == nil || ds.Filters.TokenExchangeID == "" {
			continue
		}
		for _, wc := range route.GetRoute().GetWeightedClusters().GetClusters() {
			if wc.Name != ds.Name {
				continue
			}
			cfg, err := anypb.New(exchangeSettings(ds.Filters.TokenExchangeID))
			if err != nil {
				return err
			}
			if wc.TypedPerFilterConfig == nil {
				wc.TypedPerFilterConfig = make(map[string]*anypb.Any)
			}
			wc.TypedPerFilterConfig[tokenExchangeFilterName] = cfg
		}
	}
	return nil
}

func (*tokenExchangeFilter) patchResources(table *types.ResourceVersionTable, routes []*ir.HTTPRoute) error {
	if !slices.ContainsFunc(routes, usesExchange) || table.FindCluster(tokenExchangeFilterName) != nil {
		return nil
	}
	cluster, _, err := buildSDSCluster(&ir.SDSConfig{Scheme: "unix", Address: tokenexchange.SocketPath})
	if err != nil {
		return err
	}
	cluster.Name = tokenExchangeFilterName
	cluster.LoadAssignment.ClusterName = cluster.Name
	return table.AddXdsResource(resourcev3.ClusterType, cluster)
}

func addExchangeSecret(table *types.ResourceVersionTable, bindings map[string]ir.PrivateBytes) error {
	if len(bindings) == 0 {
		return nil
	}
	// PrivateBytes masks values in normal IR serialization. Only SDS receives the contents.
	registry := make(map[string]json.RawMessage, len(bindings))
	for id, binding := range bindings {
		registry[id] = json.RawMessage(binding)
	}
	data, err := json.Marshal(registry)
	if err != nil {
		return err
	}
	return table.AddXdsResource(resourcev3.SecretType, &tlsv3.Secret{
		Name: tokenexchange.SecretName,
		Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
			Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: data}},
		}},
	})
}
