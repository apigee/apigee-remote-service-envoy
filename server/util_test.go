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
	"bytes"
	"fmt"
	"strings"
	"reflect"
	"testing"

	"github.com/apigee/apigee-remote-service-envoy/v2/testutil"
	pb "github.com/golang/protobuf/ptypes/struct"
)

func TestDecodeToMap(t *testing.T) {
	if got := DecodeToMap(nil); !testutil.Equal(got, map[string]interface{}(nil)) {
		t.Errorf("DecodeToMap(nil) = %v, want nil", got)
	}
	nullv := &pb.Value{Kind: &pb.Value_NullValue{}}
	stringv := &pb.Value{Kind: &pb.Value_StringValue{StringValue: "x"}}
	boolv := &pb.Value{Kind: &pb.Value_BoolValue{BoolValue: true}}
	numberv := &pb.Value{Kind: &pb.Value_NumberValue{NumberValue: 2.7}}
	in := &pb.Struct{Fields: map[string]*pb.Value{
		"n": nullv,
		"s": stringv,
		"b": boolv,
		"f": numberv,
		"l": {Kind: &pb.Value_ListValue{ListValue: &pb.ListValue{
			Values: []*pb.Value{nullv, stringv, boolv, numberv},
		}}},
		"S": {Kind: &pb.Value_StructValue{StructValue: &pb.Struct{Fields: map[string]*pb.Value{
			"n1": nullv,
			"b1": boolv,
		}}}},
	}}
	want := map[string]interface{}{
		"n": nil,
		"s": "x",
		"b": true,
		"f": 2.7,
		"l": []interface{}{nil, "x", true, 2.7},
		"S": map[string]interface{}{"n1": nil, "b1": true},
	}
	got := DecodeToMap(in)
	if diff := testutil.Diff(got, want); diff != "" {
		t.Error(diff)
	}

	edgeIn := &pb.Struct{Fields: map[string]*pb.Value{
		"unset_kind":    {},
		"nil_value":     nil,
		"nil_list":      {Kind: &pb.Value_ListValue{ListValue: nil}},
		"nil_struct":    {Kind: &pb.Value_StructValue{StructValue: nil}},
		"list_with_nil": {Kind: &pb.Value_ListValue{ListValue: &pb.ListValue{Values: []*pb.Value{nil, {}}}}},
	}}
	edgeWant := map[string]interface{}{
		"unset_kind":    nil,
		"nil_value":     nil,
		"nil_list":      nil,
		"nil_struct":    nil,
		"list_with_nil": []interface{}{nil, nil},
	}
	edgeGot := DecodeToMap(edgeIn)
	if diff := testutil.Diff(edgeGot, edgeWant); diff != "" {
		t.Error(diff)
	}
	if edgeGot["nil_struct"] != nil {
		t.Errorf("expected edgeGot[\"nil_struct\"] to be nil, got %T: %v", edgeGot["nil_struct"], edgeGot["nil_struct"])
	}
	if edgeGot["nil_list"] != nil {
		t.Errorf("expected edgeGot[\"nil_list\"] to be nil, got %T: %v", edgeGot["nil_list"], edgeGot["nil_list"])
	}
}

func TestProperties(t *testing.T) {
	want := map[string]string{
		"testKey1": "testValue1",
		"testKey2": "testValue2",
	}

	buffer := new(bytes.Buffer)

	err := WriteProperties(buffer, want)
	if err != nil {
		t.Fatal(err)
	}

	got, err := ReadProperties(buffer)
	if err != nil {
		t.Fatal(err)
	}

	if !reflect.DeepEqual(want, got) {
		t.Errorf("want: %v, got %v", want, got)
	}
}

// errorWriter triggers the error return in WriteProperties
type errorWriter struct{}
func (e *errorWriter) Write(p []byte) (n int, err error) { return 0, fmt.Errorf("forced error") }

func TestUtilBooster(t *testing.T) {
	err := WriteProperties(&errorWriter{}, map[string]string{"key": "value"})
	if err == nil {
		t.Error("expected error for WriteProperties, got nil")
	}

	// Hits ReadProperties edge case (value only, no key)
	extraData := "=valueOnly\nkeyNoValue="
	_, _ = ReadProperties(strings.NewReader(extraData))
}