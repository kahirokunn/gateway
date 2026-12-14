// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package tokenexchange

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	secretv3 "github.com/envoyproxy/go-control-plane/envoy/service/secret/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
)

// Serve exposes only a pod-local Unix socket. The sidecar has no Kubernetes API client.
func Serve(ctx context.Context, address, cluster, node string, gatewayNamespace bool) error {
	if address == "" || cluster == "" || node == "" {
		return errors.New("SDS address, cluster and node are required")
	}
	if err := os.Remove(SocketPath); err != nil && !os.IsNotExist(err) {
		return err
	}
	listener, err := net.Listen("unix", SocketPath)
	if err != nil {
		return err
	}
	defer listener.Close()
	if err = os.Chmod(SocketPath, 0o660); err != nil {
		return err
	}
	s := &server{}
	g := grpc.NewServer()
	authv3.RegisterAuthorizationServer(g, s)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		<-ctx.Done()
		g.GracefulStop()
	}()
	go func() {
		for ctx.Err() == nil {
			err := s.subscribe(ctx, address, &corev3.Node{Id: node, Cluster: cluster}, gatewayNamespace)
			if ctx.Err() != nil {
				return
			}
			// Avoid using a possibly revoked registration while disconnected.
			_ = s.replace(nil)
			slog.Warn("token exchange SDS stream unavailable, retrying", "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Second):
			}
		}
	}()
	return g.Serve(listener)
}

func (s *server) subscribe(ctx context.Context, address string, node *corev3.Node, gatewayNamespace bool) error {
	ca, err := os.ReadFile("/certs/ca.crt")
	if err != nil {
		return err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return errors.New("invalid xDS CA")
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}
	if gatewayNamespace {
		// This token authenticates SDS only. It is never sent to the OAuth server.
		token, err := os.ReadFile("/var/run/secrets/token/sa-token")
		if err != nil {
			return err
		}
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+strings.TrimSpace(string(token)))
	} else {
		cert, err := tls.LoadX509KeyPair("/certs/tls.crt", "/certs/tls.key")
		if err != nil {
			return err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	conn, err := grpc.NewClient(address, grpc.WithTransportCredentials(credentials.NewTLS(cfg)))
	if err != nil {
		return err
	}
	defer conn.Close()
	stream, err := secretv3.NewSecretDiscoveryServiceClient(conn).DeltaSecrets(ctx)
	if err != nil {
		return err
	}
	initial := &discoveryv3.DeltaDiscoveryRequest{
		Node:                   node,
		TypeUrl:                resourcev3.SecretType,
		ResourceNamesSubscribe: []string{SecretName},
	}
	if err = stream.Send(initial); err != nil {
		return err
	}
	for {
		resp, err := stream.Recv()
		if err != nil {
			return err
		}
		for _, removed := range resp.RemovedResources {
			if removed == SecretName {
				_ = s.replace(nil)
			}
		}
		for _, r := range resp.Resources {
			var secret tlsv3.Secret
			if r.Name != SecretName || r.Resource.UnmarshalTo(&secret) != nil || secret.Name != SecretName {
				return errors.New("unexpected SDS resource")
			}
			if err = s.replace(secret.GetGenericSecret().GetSecret().GetInlineBytes()); err != nil {
				return errors.New("invalid token exchange SDS configuration")
			}
		}
		if err = stream.Send(&discoveryv3.DeltaDiscoveryRequest{TypeUrl: resourcev3.SecretType, ResponseNonce: resp.Nonce}); err != nil {
			return err
		}
	}
}
