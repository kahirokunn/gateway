// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package translator

import (
	"testing"

	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	extauthv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_authz/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/anypb"

	egv1a1 "github.com/envoyproxy/gateway/api/v1alpha1"
	"github.com/envoyproxy/gateway/internal/ir"
	"github.com/envoyproxy/gateway/internal/tokenexchange"
	"github.com/envoyproxy/gateway/internal/xds/types"
)

func TestTokenExchangeSelectedBackend(t *testing.T) {
	filter := tokenExchangeFilter{}
	r := &ir.HTTPRoute{TokenExchangeID: "read", Destination: &ir.RouteDestination{Settings: []*ir.DestinationSetting{
		{Name: "default", Weight: new(uint32(1)), Endpoints: []*ir.DestinationEndpoint{{Host: "192.0.2.1", Port: 80}}},
		{Name: "override", Weight: new(uint32(1)), Endpoints: []*ir.DestinationEndpoint{{Host: "192.0.2.2", Port: 80}}, Filters: &ir.DestinationFilters{TokenExchangeID: "reserve"}},
	}}}
	listener := &ir.HTTPListener{Routes: []*ir.HTTPRoute{r}}
	mgr := &hcmv3.HttpConnectionManager{}
	require.NoError(t, filter.patchHCM(mgr, listener))
	require.Len(t, mgr.HttpFilters, 1)
	f := mgr.HttpFilters[0]
	require.True(t, f.Disabled)
	var config extauthv3.ExtAuthz
	require.NoError(t, f.GetTypedConfig().UnmarshalTo(&config))
	require.False(t, config.FailureModeAllow)
	require.True(t, config.EncodeRawHeaders)
	table := &types.ResourceVersionTable{}
	require.NoError(t, filter.patchResources(table, listener.Routes))
	cluster := table.FindCluster(config.GetGrpcService().GetEnvoyGrpc().ClusterName)
	require.NotNil(t, cluster)
	require.Equal(t, tokenexchange.SocketPath, cluster.LoadAssignment.Endpoints[0].LbEndpoints[0].GetEndpoint().Address.GetPipe().Path)
	chain := sortHTTPFilters([]*hcmv3.HttpFilter{f, {Name: string(egv1a1.EnvoyFilterRouter)}, {Name: string(egv1a1.EnvoyFilterExtAuthz)}, {Name: string(egv1a1.EnvoyFilterOAuth2)}}, nil)
	require.Same(t, f, chain[len(chain)-2])
	getID := func(settings map[string]*anypb.Any) string {
		var perRoute extauthv3.ExtAuthzPerRoute
		require.NoError(t, settings[f.Name].UnmarshalTo(&perRoute))
		return perRoute.GetCheckSettings().GetContextExtensions()[tokenexchange.BindingKey]
	}
	for _, rule := range []string{"read", ""} {
		r.TokenExchangeID = rule
		require.True(t, usesExchange(r))
		route := &routev3.Route{Action: &routev3.Route_Route{Route: buildXdsRouteAction(r, nil)}}
		require.NoError(t, filter.patchRoute(route, r, listener))
		if rule != "" {
			require.Equal(t, "read", getID(route.TypedPerFilterConfig))
		} else {
			require.Empty(t, route.TypedPerFilterConfig)
		}
		clusters := route.GetRoute().GetWeightedClusters().GetClusters()
		require.Len(t, clusters, 2)
		require.Empty(t, clusters[0].TypedPerFilterConfig)
		require.Equal(t, "reserve", getID(clusters[1].TypedPerFilterConfig))
	}
}
