// Copyright Envoy Gateway Authors
// SPDX-License-Identifier: Apache-2.0
// The full text of the Apache license is available in the LICENSE file at
// the root of the repo.

package tokenexchange

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	statuspb "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc/codes"
)

type registry map[string]*client

type server struct {
	authv3.UnimplementedAuthorizationServer
	active atomic.Pointer[registry]
}

// Replace the whole registry at once, including removals. In-flight requests
// can finish, but no new request can reuse an old client certificate.
func (s *server) replace(data []byte) error {
	next := make(registry)
	if len(data) > 0 {
		var bindings map[string]*Binding
		if err := json.Unmarshal(data, &bindings); err != nil {
			return errors.New("invalid token exchange registry")
		}
		for id, b := range bindings {
			if id == "" || b == nil {
				return errors.New("invalid token exchange binding")
			}
			c, err := newClient(b)
			if err != nil {
				return err
			}
			next[id] = c
		}
	}
	if old := s.active.Swap(&next); old != nil {
		for _, c := range *old {
			c.http.CloseIdleConnections()
		}
	}
	return nil
}

func (s *server) Check(ctx context.Context, req *authv3.CheckRequest) (*authv3.CheckResponse, error) {
	attrs := req.GetAttributes()
	clients := s.active.Load()
	if clients == nil {
		return denied(http.StatusServiceUnavailable), nil
	}
	c := (*clients)[attrs.GetContextExtensions()[BindingKey]]
	if c == nil {
		return denied(http.StatusServiceUnavailable), nil
	}

	// encode_raw_headers preserves duplicate Authorization fields.
	var subject string
	for _, h := range attrs.GetRequest().GetHttp().GetHeaderMap().GetHeaders() {
		if !strings.EqualFold(h.Key, "authorization") {
			continue
		}
		scheme, token, ok := strings.Cut(string(h.RawValue), " ")
		token = strings.TrimLeft(token, " ")
		if subject != "" || !ok || !strings.EqualFold(scheme, "bearer") || !bearerToken.MatchString(token) {
			return denied(http.StatusUnauthorized), nil
		}
		subject = token
	}
	if subject == "" {
		return denied(http.StatusUnauthorized), nil
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	token, code := c.exchange(ctx, subject)
	if code != http.StatusOK {
		return denied(code), nil
	}

	return &authv3.CheckResponse{
		Status: &statuspb.Status{Code: int32(codes.OK)},
		HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: &authv3.OkHttpResponse{
			Headers: []*corev3.HeaderValueOption{{
				Header:       &corev3.HeaderValue{Key: "authorization", Value: "Bearer " + token},
				AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
			}},
		}},
	}, nil
}

func denied(code int) *authv3.CheckResponse {
	response := &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: typev3.StatusCode(code)}}
	if code == http.StatusUnauthorized {
		response.Headers = []*corev3.HeaderValueOption{{Header: &corev3.HeaderValue{Key: "www-authenticate", Value: "Bearer"}}}
	}
	return &authv3.CheckResponse{
		Status:       &statuspb.Status{Code: int32(codes.PermissionDenied)},
		HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: response},
	}
}
