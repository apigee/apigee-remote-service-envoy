// Copyright 2021 Google LLC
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

package server

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/apigee/apigee-remote-service-golib/v2/auth"
	"github.com/apigee/apigee-remote-service-golib/v2/product"
	core "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	v3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	als "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestEncodeMetadata(t *testing.T) {
	h := &multitenantContext{
		&Handler{
			orgName:       "org",
			envName:       "*",
			isMultitenant: true,
		},
		"env",
	}
	authContext := &auth.Context{
		Context:          h,
		ClientID:         "clientid",
		AccessToken:      "accesstoken",
		Application:      "application",
		APIProducts:      []string{"prod1", "prod2"},
		DeveloperEmail:   "dev@google.com",
		Scopes:           []string{"scope1", "scope2"},
		CustomAttributes: "{\"tier\":\"standard\"}",
		AnalyticsProduct: "prod1",
	}
	api := "api"
	metadata := encodeExtAuthzMetadata(api, authContext, true)
	headers := map[string]string{}
	for k, v := range metadata.GetFields() {
		headers[k] = v.GetStringValue()
	}

	equal := func(key, want string) {
		if headers[key] != want {
			t.Errorf("got: '%s', want: '%s'", headers[key], want)
		}
	}

	equal(headerAccessToken, authContext.AccessToken)
	equal(headerAPI, api)
	equal(headerAPIProducts, strings.Join(authContext.APIProducts, ","))
	equal(headerApplication, authContext.Application)
	equal(headerClientID, authContext.ClientID)
	equal(headerDeveloperEmail, authContext.DeveloperEmail)
	equal(headerEnvironment, authContext.Environment())
	equal(headerOrganization, authContext.Organization())
	equal(headerScope, strings.Join(authContext.Scopes, " "))
	equal(headerCustomAttributes, authContext.CustomAttributes)
	equal(headerAnalyticsProduct, authContext.AnalyticsProduct)

	api2, ac2 := h.decodeExtAuthzMetadata(metadata.GetFields())
	if api != api2 {
		t.Errorf("got: '%s', want: '%s'", api2, api)
	}

	if !reflect.DeepEqual(*authContext, *ac2) {
		t.Errorf("\ngot:\n%#v,\nwant\n%#v\n", *ac2, *authContext)
	}
}

func TestEncodeMetadataNilCheck(t *testing.T) {
	if encodeExtAuthzMetadata("api", nil, true) != nil {
		t.Errorf("should return nil if no context")
	}
}

func TestEncodeMetadataAuthorizedField(t *testing.T) {
	h := &Handler{
		orgName: "org",
		envName: "env",
	}
	authContext := &auth.Context{
		Context:          h,
		ClientID:         "clientid",
		AccessToken:      "accesstoken",
		Application:      "application",
		APIProducts:      []string{"prod1", "prod2"},
		DeveloperEmail:   "dev@google.com",
		Scopes:           []string{"scope1", "scope2"},
		CustomAttributes: "",
		AnalyticsProduct: "prod1",
	}

	metadata := encodeExtAuthzMetadata("api", authContext, true)
	value, ok := metadata.GetFields()[headerAuthorized]
	if !ok {
		t.Fatalf("'x-apigee-authorized' field not found in metadata")
	}
	if value.GetStringValue() != "true" {
		t.Errorf("'x-apigee-authorized' should be true, got %s", value.GetStringValue())
	}

	metadata = encodeExtAuthzMetadata("api", authContext, false)
	_, ok = metadata.GetFields()[headerAuthorized]
	if ok {
		t.Fatalf("should not have 'x-apigee-authorized' field in metadata")
	}
}

func TestEncodeMetadataHeadersExceptions(t *testing.T) {
	h := &Handler{
		orgName: "org",
		envName: "*",
	}
	h.apiHeader = "api"
	metadata := &structpb.Struct{
		Fields: map[string]*structpb.Value{
			headerAPI: stringValueFrom("api"),
		},
	}

	api, ac := h.decodeExtAuthzMetadata(metadata.GetFields())
	if ac.Environment() != "*" {
		t.Errorf("got: %s, want: %s", ac.Environment(), "*")
	}
	if api != "api" {
		t.Errorf("got: %s, want: %s", api, "api")
	}

	h.isMultitenant = true
	api, ac = h.decodeExtAuthzMetadata(metadata.GetFields())
	if api != "api" {
		t.Errorf("got: %s, want: %s", api, "api")
	}
	if ac.Organization() != h.orgName {
		t.Errorf("got: %s, want: %s", ac.Organization(), h.orgName)
	}
	if ac.Environment() != "" {
		t.Errorf("got: %s, want empty string", ac.Environment())
	}

	metadata.Fields[headerEnvironment] = stringValueFrom("test")
	api, ac = h.decodeExtAuthzMetadata(metadata.GetFields())
	if api != "api" {
		t.Errorf("got: %s, want: %s", api, "api")
	}
	if ac.Organization() != h.orgName {
		t.Errorf("got: %s, want: %s", ac.Organization(), h.orgName)
	}
	if ac.Environment() != "test" {
		t.Errorf("got: %s, want: %s", ac.Environment(), "test")
	}
}

func TestIsValidEnvironment(t *testing.T) {
	valid := []string{
		"prod",
		"test",
		"staging-1",
		"qa_env_02",
		"A1-b_2",
		strings.Repeat("a", 64),
	}
	for _, env := range valid {
		if !isValidEnvironment(env) {
			t.Errorf("isValidEnvironment(%q) = false, want true", env)
		}
	}

	invalid := []string{
		"",
		".",
		"..",
		"../tmp/pwned",
		"../../../../../../../../tmp/pwned",
		"../../../../poc/ssrf",
		"prod/sub",
		`prod\sub`,
		"prod~other",
		"prod%2fsub",
		"prod?x=1",
		"prod#frag",
		"prod env",
		"prod.v1",
		strings.Repeat("a", 65),
	}
	for _, env := range invalid {
		if isValidEnvironment(env) {
			t.Errorf("isValidEnvironment(%q) = true, want false", env)
		}
	}
}

func TestDecodeExtAuthzMetadataMultitenantValidation(t *testing.T) {
	pm := &testProductMan{
		products: product.ProductsNameMap{
			"p1": &product.APIProduct{
				Name:         "p1",
				Environments: []string{"prod", "staging-1"},
			},
			"nil-entry": nil,
		},
	}

	h := &Handler{
		orgName:       "org",
		envName:       "*",
		isMultitenant: true,
		productMan:    pm,
	}

	testCases := []struct {
		name     string
		env      string
		wantAPI  string
		wantEnv  string
		wantDrop bool
	}{
		{
			name:    "known valid env accepted",
			env:     "prod",
			wantAPI: "api",
			wantEnv: "prod",
		},
		{
			name:    "second known valid env accepted",
			env:     "staging-1",
			wantAPI: "api",
			wantEnv: "staging-1",
		},
		{
			name:     "filesystem path traversal rejected",
			env:      "../../../../../../../../tmp/pwned",
			wantDrop: true,
		},
		{
			name:     "signed-URL SSRF traversal rejected",
			env:      "../../../../poc/ssrf",
			wantDrop: true,
		},
		{
			name:     "tenant delimiter tilde rejected",
			env:      "prod~evil",
			wantDrop: true,
		},
		{
			name:     "unknown syntactically valid env rejected",
			env:      "flood-0",
			wantDrop: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fields := map[string]*structpb.Value{
				headerAPI:         stringValueFrom("api"),
				headerEnvironment: stringValueFrom(tc.env),
			}
			api, ac := h.decodeExtAuthzMetadata(fields)
			if tc.wantDrop {
				if api != "" || ac != nil {
					t.Fatalf("expected record to be dropped, got api=%q ac=%#v", api, ac)
				}
				return
			}
			if api != tc.wantAPI || ac == nil || ac.Environment() != tc.wantEnv {
				t.Fatalf("got api=%q ac=%#v, want api=%q env=%q", api, ac, tc.wantAPI, tc.wantEnv)
			}
		})
	}

	// Fail closed when productMan is configured but has no loaded products.
	hEmpty := &Handler{
		orgName:       "org",
		envName:       "*",
		isMultitenant: true,
		productMan:    &testProductMan{products: product.ProductsNameMap{}},
	}
	if api, ac := hEmpty.decodeExtAuthzMetadata(map[string]*structpb.Value{
		headerAPI:         stringValueFrom("api"),
		headerEnvironment: stringValueFrom("prod"),
	}); api != "" || ac != nil {
		t.Errorf("expected empty-product catalog to fail closed for %q, got api=%q ac=%#v", "prod", api, ac)
	}
	if api, ac := hEmpty.decodeExtAuthzMetadata(map[string]*structpb.Value{
		headerAPI:         stringValueFrom("api"),
		headerEnvironment: stringValueFrom("../../../../tmp/pwned"),
	}); api != "" || ac != nil {
		t.Errorf("expected traversal env to be rejected when products are empty, got api=%q ac=%#v", api, ac)
	}
}

type countingProductMan struct {
	testProductMan
	calls int
}

func (c *countingProductMan) Products() product.ProductsNameMap {
	c.calls++
	return c.products
}

func TestIsKnownEnvironmentCacheAndFailClosed(t *testing.T) {
	pm := &countingProductMan{
		testProductMan: testProductMan{
			products: product.ProductsNameMap{
				"p1": &product.APIProduct{
					Name:         "p1",
					Environments: []string{"prod"},
				},
			},
		},
	}
	h := &Handler{
		orgName:       "org",
		envName:       "*",
		isMultitenant: true,
		productMan:    pm,
	}

	for i := 0; i < 100; i++ {
		if !h.isKnownEnvironment("prod") {
			t.Fatalf("call %d: expected prod to be known", i)
		}
		if h.isKnownEnvironment(fmt.Sprintf("flood-%d", i)) {
			t.Fatalf("call %d: expected flood-%d to be rejected", i, i)
		}
	}
	if pm.calls != 1 {
		t.Errorf("Products() called %d times across 200 checks, want 1 (cached)", pm.calls)
	}

	// Expire cache and verify refresh picks up newly added environments.
	pm.products["p2"] = &product.APIProduct{
		Name:         "p2",
		Environments: []string{"staging"},
	}
	h.knownEnvsMu.Lock()
	h.knownEnvsUpdatedAt = time.Now().Add(-2 * knownEnvsCacheTTL)
	h.knownEnvsMu.Unlock()

	if !h.isKnownEnvironment("staging") {
		t.Errorf("expected staging to be known after cache TTL refresh")
	}
	if pm.calls != 2 {
		t.Errorf("Products() called %d times after TTL expiry, want 2", pm.calls)
	}
}

func TestHandleHTTPLogsMultitenantEnvValidation(t *testing.T) {
	analyticsMan := &testAnalyticsMan{}
	pm := &testProductMan{
		products: product.ProductsNameMap{
			"p1": &product.APIProduct{
				Name:         "p1",
				Environments: []string{"prod"},
			},
		},
	}
	s := AccessLogServer{
		handler: &Handler{
			orgName:       "org",
			envName:       "*",
			isMultitenant: true,
			analyticsMan:  analyticsMan,
			productMan:    pm,
		},
	}

	makeEntry := func(env string) *v3.HTTPAccessLogEntry {
		return &v3.HTTPAccessLogEntry{
			Request: &v3.HTTPRequestProperties{
				Path:          "/v1/test",
				RequestMethod: core.RequestMethod_GET,
			},
			Response: &v3.HTTPResponseProperties{},
			CommonProperties: &v3.AccessLogCommon{
				Metadata: &core.Metadata{
					FilterMetadata: map[string]*structpb.Struct{
						extAuthzFilterNamespace: {
							Fields: map[string]*structpb.Value{
								headerAPI:         stringValueFrom("api"),
								headerEnvironment: stringValueFrom(env),
							},
						},
					},
				},
			},
		}
	}

	entries := []*v3.HTTPAccessLogEntry{
		makeEntry("prod"),
		makeEntry("../../../../../../../../tmp/pwned"),
		makeEntry("../../../../poc/ssrf"),
	}
	for i := 0; i < 100; i++ {
		entries = append(entries, makeEntry(fmt.Sprintf("flood-%d", i)))
	}

	msg := &als.StreamAccessLogsMessage_HttpLogs{
		HttpLogs: &als.StreamAccessLogsMessage_HTTPAccessLogEntries{
			LogEntry: entries,
		},
	}
	if err := s.handleHTTPLogs(msg); err != nil {
		t.Fatalf("handleHTTPLogs returned unexpected error: %v", err)
	}
	if len(analyticsMan.records) != 1 {
		t.Fatalf("got %d analytics records, want 1 (only known valid env)", len(analyticsMan.records))
	}
	if analyticsMan.records[0].Environment != "prod" {
		t.Errorf("got Environment %q, want %q", analyticsMan.records[0].Environment, "prod")
	}
}
