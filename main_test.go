// Copyright 2026 Google LLC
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

package main

import (
	"context"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestRecoveryUnaryInterceptor(t *testing.T) {
	info := &grpc.UnaryServerInfo{FullMethod: "/envoy.service.auth.v3.Authorization/Check"}

	resp, err := recoveryUnaryInterceptor(context.Background(), nil, info, func(ctx context.Context, req interface{}) (interface{}, error) {
		panic("boom")
	})
	if resp != nil {
		t.Errorf("expected nil response on panic, got %v", resp)
	}
	if status.Code(err) != codes.Internal {
		t.Errorf("got status code %v, want %v", status.Code(err), codes.Internal)
	}

	okResp, err := recoveryUnaryInterceptor(context.Background(), nil, info, func(ctx context.Context, req interface{}) (interface{}, error) {
		return "ok", nil
	})
	if err != nil || okResp != "ok" {
		t.Errorf("expected ok response without error, got resp=%v err=%v", okResp, err)
	}
}

func TestRecoveryStreamInterceptor(t *testing.T) {
	info := &grpc.StreamServerInfo{FullMethod: "/envoy.service.accesslog.v3.AccessLogService/StreamAccessLogs"}

	err := recoveryStreamInterceptor(nil, nil, info, func(srv interface{}, stream grpc.ServerStream) error {
		panic("stream boom")
	})
	if status.Code(err) != codes.Internal {
		t.Errorf("got status code %v, want %v", status.Code(err), codes.Internal)
	}

	if err := recoveryStreamInterceptor(nil, nil, info, func(srv interface{}, stream grpc.ServerStream) error {
		return nil
	}); err != nil {
		t.Errorf("expected nil error on normal stream, got %v", err)
	}
}
