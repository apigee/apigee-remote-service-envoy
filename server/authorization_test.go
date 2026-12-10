// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package protostruct supports operations on the protocol buffer Struct message.
package server

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"testing"
	"time"

	"github.com/apigee/apigee-remote-service-golib/v2/analytics"
	libAuth "github.com/apigee/apigee-remote-service-golib/v2/auth"
	apigeeContext "github.com/apigee/apigee-remote-service-golib/v2/context"
	"github.com/apigee/apigee-remote-service-golib/v2/product"
	"github.com/apigee/apigee-remote-service-golib/v2/quota"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	v3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/gogo/googleapis/google/rpc"
	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRegister(t *testing.T) {
	opts := []grpc.ServerOption{}
	grpcServer := grpc.NewServer(opts...)
	server := AuthorizationServer{}
	h := &Handler{}
	server.Register(grpcServer, h)
	if h != server.handler {
		t.Errorf("want: %v, got: %v", h, server.handler)
	}
	grpcServer.Stop()
}

func TestCheck(t *testing.T) {

	jwtClaims := &structpb.Struct{
		Fields: map[string]*structpb.Value{
			"apigee": {
				Kind: &structpb.Value_StructValue{
					StructValue: &structpb.Struct{
						Fields: map[string]*structpb.Value{
							"api_product_list": {
								Kind: &structpb.Value_StringValue{
									StringValue: "product1,product2",
								},
							},
						},
					},
				},
			},
		},
	}

	headers := map[string]string{}

	products := product.ProductsNameMap{
		"product1": &product.APIProduct{
			DisplayName:  "product1",
			Environments: []string{"test"},
		},
	}

	uri := "path?x-api-key=foo"
	req := &v3.CheckRequest{
		Attributes: &v3.AttributeContext{
			Request: &v3.AttributeContext_Request{
				Http: &v3.AttributeContext_HttpRequest{
					Path:    uri,
					Headers: headers,
				},
			},
			MetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					jwtFilterMetadataKey: jwtClaims,
				},
			},
		},
	}

	testAuthMan := &testAuthMan{}
	testProductMan := &testProductMan{
		api:     "api",
		resolve: true,
	}
	testQuotaMan := &testQuotaMan{}
	testAnalyticsMan := &testAnalyticsMan{}
	server := AuthorizationServer{
		handler: &Handler{
			apiKeyClaim:           headerClientID,
			apiHeader:             headerAPI,
			apiKeyHeader:          "x-api-key",
			authMan:               testAuthMan,
			productMan:            testProductMan,
			quotaMan:              testQuotaMan,
			jwtProviderKey:        "apigee",
			appendMetadataHeaders: true,
			analyticsMan:          testAnalyticsMan,
		},
	}

	// no api header
	var resp *v3.CheckResponse
	var err error
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.UNAUTHENTICATED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.UNAUTHENTICATED))
	}
	headers[headerAPI] = "api"

	// ErrNoAuth
	testAuthMan.sendAuth(nil, libAuth.ErrNoAuth)
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.UNAUTHENTICATED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.UNAUTHENTICATED))
	}

	// ErrBadAuth
	testAuthMan.sendAuth(nil, libAuth.ErrBadAuth)
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}

	// ErrInternalError
	testAuthMan.sendAuth(nil, libAuth.ErrInternalError)
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.INTERNAL) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.INTERNAL))
	}

	// reset auth error
	testAuthMan.sendAuth(nil, nil)

	// no products
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}

	// no matched products
	testAuthMan.sendAuth(&libAuth.Context{
		APIProducts: []string{"no match"},
	}, nil)
	testProductMan.products = products
	testProductMan.resolve = false
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}
	testProductMan.resolve = true

	// no products authenticated
	testAuthMan.sendAuth(&libAuth.Context{
		APIProducts: []string{},
	}, nil)
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}

	// valid auth
	testAuthMan.sendAuth(&libAuth.Context{
		APIProducts: []string{"product1"},
	}, nil)

	// quota exceeded
	products["product1"].QuotaLimitInt = 2
	testQuotaMan.exceeded = 2
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.RESOURCE_EXHAUSTED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.RESOURCE_EXHAUSTED))
	}
	code := resp.HttpResponse.(*v3.CheckResponse_DeniedResponse).DeniedResponse.Status.Code
	if code != http.StatusTooManyRequests {
		t.Errorf("got: %d, want: %d", code, http.StatusTooManyRequests)
	}
	testQuotaMan.exceeded = 0

	// quota error
	testQuotaMan.sendError = errors.New("quota error")
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.INTERNAL) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.INTERNAL))
	}
	testQuotaMan.sendError = nil

	// all OK
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}

	// bad api in context metadata
	req.Attributes.ContextExtensions = map[string]string{}
	req.Attributes.ContextExtensions[apiContextKey] = "bad-api"
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}

	// good api in context supersedes even if api header is bad
	headers[headerAPI] = "bad-api"
	req.Attributes.ContextExtensions[apiContextKey] = "api"
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}
	delete(req.Attributes.ContextExtensions, apiContextKey)
	headers[headerAPI] = "api"

	// testAuthMan.ctx
	if testAuthMan.apiKey != "foo" {
		t.Errorf("got: %s, want: %s", testAuthMan.apiKey, "foo")
	}
	// testAuthMan.claims
	if testAuthMan.apiKeyClaimKey != headerClientID {
		t.Errorf("got: %s, want: %s", testAuthMan.apiKeyClaimKey, headerClientID)
	}

	// non-existing jwtProviderKey
	server.handler.jwtProviderKey = "not-apigee"
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}

	// testAuthMan.claims should be nil
	if len(testAuthMan.claims) != 0 {
		t.Errorf("got: %d, want: empty claims", len(testAuthMan.claims))
	}

	// empty jwtProviderKey to enter the claims loop
	server.handler.jwtProviderKey = ""
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}

	// testAuthMan.claims should be nil
	if len(testAuthMan.claims) != 1 {
		t.Errorf("got: %d, want: claims length to be 1", len(testAuthMan.claims))
	}

	// check deny when allowUnauthorized = true
	server.handler.allowUnauthorized = true
	testProductMan.resolve = false
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}

	// improper context, not multitenant
	server.handler.envName = "test"
	req.Attributes.ContextExtensions[envContextKey] = "prod"
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.INTERNAL) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.INTERNAL))
	}

	// multitenant missing context
	server.handler.envName = "*"
	server.handler.isMultitenant = true
	delete(req.Attributes.ContextExtensions, envContextKey)
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.INTERNAL) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.INTERNAL))
	}

	// multitenant receives context
	req.Attributes.ContextExtensions[envContextKey] = "test"
	if resp, err = server.Check(context.Background(), req); err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.OK) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.OK))
	}
}

func TestImmediateAnalytics(t *testing.T) {

	jwtClaims := &structpb.Struct{}

	headers := map[string]string{
		"User-Agent":      "User-Agent",
		"X-Forwarded-For": "X-Forwarded-For",
		headerAPI:         "api",
	}

	requestPath := "path"
	uri := requestPath + "?x-api-key=foo"
	requestTime := time.Now()
	nowProto := timestamppb.New(requestTime)

	req := &v3.CheckRequest{
		Attributes: &v3.AttributeContext{
			Request: &v3.AttributeContext_Request{
				Http: &v3.AttributeContext_HttpRequest{
					Path:    uri,
					Headers: headers,
					Method:  http.MethodGet,
				},
				Time: nowProto,
			},
			MetadataContext: &core.Metadata{
				FilterMetadata: map[string]*structpb.Struct{
					jwtFilterMetadataKey: jwtClaims,
				},
			},
		},
	}

	testAuthMan := &testAuthMan{}
	ac := &libAuth.Context{
		ClientID:         "client id",
		AccessToken:      "token",
		Application:      "app",
		APIProducts:      []string{"not-accepted-product", "accepted-product"},
		Expires:          time.Now(),
		DeveloperEmail:   "email",
		Scopes:           []string{"scope"},
		APIKey:           "apikey",
		CustomAttributes: "{\"tier\":\"standard\"}",
		AnalyticsProduct: "accepted-product",
	}
	testAuthMan.sendAuth(ac, libAuth.ErrBadAuth)

	testProductMan := &testProductMan{
		resolve: true,
		api:     "api",
	}
	testQuotaMan := &testQuotaMan{}
	testAnalyticsMan := &testAnalyticsMan{}
	server := AuthorizationServer{
		handler: &Handler{
			orgName:               "org",
			envName:               "env",
			apiKeyClaim:           headerClientID,
			apiHeader:             headerAPI,
			apiKeyHeader:          "x-api-key",
			authMan:               testAuthMan,
			productMan:            testProductMan,
			quotaMan:              testQuotaMan,
			analyticsMan:          testAnalyticsMan,
			jwtProviderKey:        "apigee",
			appendMetadataHeaders: true,
		},
	}

	var resp *v3.CheckResponse
	resp, err := server.Check(context.Background(), req)
	if err != nil {
		t.Errorf("should not get error. got: %s", err)
	}
	if resp.Status.Code != int32(rpc.PERMISSION_DENIED) {
		t.Errorf("got: %d, want: %d", resp.Status.Code, int32(rpc.PERMISSION_DENIED))
	}

	if len(testAnalyticsMan.records) != 1 {
		t.Fatalf("got: %d, want: %d", len(testAnalyticsMan.records), 1)
	}

	got := testAnalyticsMan.records[0]
	want := analytics.Record{
		ClientReceivedStartTimestamp: requestTime.UnixNano() / 1000000,
		ClientReceivedEndTimestamp:   requestTime.UnixNano() / 1000000,
		TargetSentStartTimestamp:     0,
		TargetSentEndTimestamp:       0,
		TargetReceivedStartTimestamp: 0,
		TargetReceivedEndTimestamp:   0,
		RecordType:                   "APIAnalytics",
		APIProxy:                     headers[headerAPI],
		RequestURI:                   uri,
		RequestPath:                  requestPath,
		RequestVerb:                  http.MethodGet,
		ClientIP:                     headers["X-Forwarded-For"],
		UserAgent:                    headers["User-Agent"],
		APIProxyRevision:             0,
		ResponseStatusCode:           http.StatusForbidden,
		DeveloperEmail:               ac.DeveloperEmail,
		DeveloperApp:                 ac.Application,
		AccessToken:                  ac.AccessToken,
		ClientID:                     ac.ClientID,
		APIProduct:                   ac.AnalyticsProduct,
		Organization:                 server.handler.orgName,
		Environment:                  server.handler.envName,
		GatewaySource:                gatewaySource,
		// the following fields vary, ignore them
		ClientSentStartTimestamp: got.ClientSentStartTimestamp,
		ClientSentEndTimestamp:   got.ClientSentEndTimestamp,
		GatewayFlowID:            got.GatewayFlowID,
	}

	if got.ClientSentStartTimestamp < requestTime.Unix() {
		t.Errorf("got: %d, want >=: %d", got.ClientSentStartTimestamp, requestTime.Unix())
	}
	if got.ClientSentEndTimestamp < got.ClientSentStartTimestamp {
		t.Errorf("got: %d, want >=: %d", got.ClientSentEndTimestamp, got.ClientSentStartTimestamp)
	}
	if got.GatewayFlowID == "" {
		t.Errorf("GatewayFlowID should not be empty")
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("got: %#v, want: %#v", got, want)
	}
}

func TestCheckMultitenantEnvValidation(t *testing.T) {
	knownProducts := product.ProductsNameMap{
		"p1": &product.APIProduct{
			Name:         "p1",
			DisplayName:  "p1",
			Environments: []string{"prod"},
		},
	}

	rejectedCases := []struct {
		name     string
		env      string
		products product.ProductsNameMap
	}{
		{
			name:     "filesystem path traversal",
			env:      "../../../../../../../../tmp/pwned-check",
			products: knownProducts,
		},
		{
			name:     "signed-URL SSRF traversal",
			env:      "../../../../poc/ssrf-check",
			products: knownProducts,
		},
		{
			name:     "tenant delimiter tilde",
			env:      "prod~evil-check",
			products: knownProducts,
		},
		{
			name:     "unknown syntactically valid env",
			env:      "flood-unauth-check-0",
			products: knownProducts,
		},
		{
			name:     "empty product catalog fails closed",
			env:      "prod-empty-catalog",
			products: product.ProductsNameMap{},
		},
	}

	for _, tc := range rejectedCases {
		t.Run("reject/"+tc.name, func(t *testing.T) {
			authMan := &testAuthMan{}
			authMan.sendAuth(nil, libAuth.ErrNoAuth)
			analyticsMan := &testAnalyticsMan{}
			srv := AuthorizationServer{
				handler: &Handler{
					orgName:       "org",
					envName:       "*",
					isMultitenant: true,
					apiHeader:     headerAPI,
					apiKeyHeader:  "x-api-key",
					authMan:       authMan,
					productMan:    &testProductMan{products: tc.products, api: "api", resolve: true},
					quotaMan:      &testQuotaMan{},
					analyticsMan:  analyticsMan,
				},
			}
			req := &v3.CheckRequest{
				Attributes: &v3.AttributeContext{
					ContextExtensions: map[string]string{
						envContextKey: tc.env,
					},
					Request: &v3.AttributeContext_Request{
						Http: &v3.AttributeContext_HttpRequest{
							Path:    "/v1/test",
							Method:  http.MethodGet,
							Headers: map[string]string{headerAPI: "api"},
						},
						Time: timestamppb.Now(),
					},
				},
			}

			resp, err := srv.Check(context.Background(), req)
			if err != nil {
				t.Fatalf("Check returned error: %v", err)
			}
			if resp.Status.Code != int32(rpc.INTERNAL) {
				t.Errorf("got status %d, want INTERNAL (%d)", resp.Status.Code, rpc.INTERNAL)
			}
			if authMan.ctx != nil {
				t.Errorf("Authenticate() was called with ctx=%#v, expected rejection before Authenticate", authMan.ctx)
			}
			if len(analyticsMan.records) != 0 {
				t.Errorf("got %d analytics records, want 0 (unvalidated env must never reach SendRecords)", len(analyticsMan.records))
			}

			// Verify no Prometheus series was created with the attacker-controlled env label.
			families, err := prometheus.DefaultGatherer.Gather()
			if err != nil {
				t.Fatalf("Gather metrics: %v", err)
			}
			for _, mf := range families {
				if mf.GetName() != "auth_requests_seconds" {
					continue
				}
				for _, m := range mf.GetMetric() {
					for _, lp := range m.GetLabel() {
						if lp.GetName() == "env" && lp.GetValue() == tc.env {
							t.Errorf("unexpected Prometheus auth_requests_seconds label env=%q emitted for rejected env", tc.env)
						}
					}
				}
			}
		})
	}

	t.Run("accept known env still logs unauthenticated analytics", func(t *testing.T) {
		authMan := &testAuthMan{}
		authMan.sendAuth(nil, libAuth.ErrNoAuth)
		analyticsMan := &testAnalyticsMan{}
		srv := AuthorizationServer{
			handler: &Handler{
				orgName:       "org",
				envName:       "*",
				isMultitenant: true,
				apiHeader:     headerAPI,
				apiKeyHeader:  "x-api-key",
				authMan:       authMan,
				productMan:    &testProductMan{products: knownProducts, api: "api", resolve: true},
				quotaMan:      &testQuotaMan{},
				analyticsMan:  analyticsMan,
			},
		}
		req := &v3.CheckRequest{
			Attributes: &v3.AttributeContext{
				ContextExtensions: map[string]string{
					envContextKey: "prod",
				},
				Request: &v3.AttributeContext_Request{
					Http: &v3.AttributeContext_HttpRequest{
						Path:    "/v1/test",
						Method:  http.MethodGet,
						Headers: map[string]string{headerAPI: "api"},
					},
					Time: timestamppb.Now(),
				},
			},
		}

		resp, err := srv.Check(context.Background(), req)
		if err != nil {
			t.Fatalf("Check returned error: %v", err)
		}
		if resp.Status.Code != int32(rpc.UNAUTHENTICATED) {
			t.Errorf("got status %d, want UNAUTHENTICATED (%d)", resp.Status.Code, rpc.UNAUTHENTICATED)
		}
		if len(analyticsMan.records) != 1 || analyticsMan.records[0].Environment != "prod" {
			t.Errorf("expected 1 analytics record for env=prod, got %#v", analyticsMan.records)
		}
	})
}

type testAuthMan struct {
	ctx             apigeeContext.Context
	apiKey          string
	claims          map[string]interface{}
	apiKeyClaimKey  string
	makeContextFunc func(ctx apigeeContext.Context) (*libAuth.Context, error)
}

func (a *testAuthMan) Close() {}
func (a *testAuthMan) Authenticate(ctx apigeeContext.Context, apiKey string, claims map[string]interface{},
	apiKeyClaimKey string) (*libAuth.Context, error) {
	a.ctx = ctx
	a.apiKey = apiKey
	a.claims = claims
	a.apiKeyClaimKey = apiKeyClaimKey

	return a.makeContextFunc(ctx)
}

func (a *testAuthMan) sendAuth(ac *libAuth.Context, err error) {
	if ac == nil {
		ac = &libAuth.Context{}
	}
	a.makeContextFunc = func(ctx apigeeContext.Context) (*libAuth.Context, error) {
		ac.Context = ctx
		return ac, err
	}
}

type testProductMan struct {
	products map[string]*product.APIProduct
	api      string
	resolve  bool
}

func (p *testProductMan) Close() {}
func (p *testProductMan) Products() product.ProductsNameMap {
	return p.products
}
func (p *testProductMan) Authorize(ac *libAuth.Context, api, path, method string) []product.AuthorizedOperation {
	if !p.resolve {
		return nil
	}
	if api != p.api {
		return nil
	}
	values := []product.AuthorizedOperation{}
	for _, p := range p.products {
		values = append(values, product.AuthorizedOperation{
			ID:         p.DisplayName,
			QuotaLimit: 42,
		})
	}
	return values
}

type testQuotaMan struct {
	exceeded  int64
	sendError error
}

func (q *testQuotaMan) Start() {}
func (q *testQuotaMan) Close() {}
func (q *testQuotaMan) Apply(auth *libAuth.Context, p product.AuthorizedOperation, args quota.Args) (*quota.Result, error) {
	if q.sendError != nil {
		return nil, q.sendError
	}
	return &quota.Result{
		Exceeded: q.exceeded,
	}, nil
}
