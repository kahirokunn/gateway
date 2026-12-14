// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package cmd

import (
	"os"
	"os/signal"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/envoyproxy/gateway/internal/tokenexchange"
)

func getTokenExchangeCommand() *cobra.Command {
	var address, cluster, node string
	var gatewayNamespace bool
	cmd := &cobra.Command{
		Use:   "token-exchange",
		Short: "Serve OAuth token exchange requests from the local Envoy proxy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
			defer cancel()
			return tokenexchange.Serve(ctx, address, cluster, node, gatewayNamespace)
		},
	}
	cmd.Flags().StringVar(&address, "sds-address", "", "Envoy Gateway SDS address")
	cmd.Flags().StringVar(&cluster, "service-cluster", "", "Envoy service cluster")
	cmd.Flags().StringVar(&node, "service-node", "", "Envoy pod name")
	cmd.Flags().BoolVar(&gatewayNamespace, "gateway-namespace-mode", false, "Authenticate SDS with the projected xDS token")
	return cmd
}
