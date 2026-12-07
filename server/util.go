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


package server

import (
	"bufio"
	"fmt"
	"io"
	"strings"

	pb "github.com/golang/protobuf/ptypes/struct"
)

// DecodeToMap converts a pb.Struct to a map from strings to Go types.
// Unset or invalid values decode to nil.
func DecodeToMap(s *pb.Struct) map[string]interface{} {
	if s == nil { return nil }
	m := make(map[string]interface{}, len(s.Fields))
	for k, v := range s.Fields {
		m[k] = decodeValue(v)
	}
	return m
}

func decodeValue(v *pb.Value) interface{} {
	if v == nil {
		return nil
	}
	switch k := v.Kind.(type) {
	case *pb.Value_NullValue:
		return nil
	case *pb.Value_NumberValue:
		return k.NumberValue
	case *pb.Value_StringValue:
		return k.StringValue
	case *pb.Value_BoolValue:
		return k.BoolValue
	case *pb.Value_StructValue:
		if k.StructValue == nil {
			return nil
		}
		return DecodeToMap(k.StructValue)
	case *pb.Value_ListValue:
		if k.ListValue == nil {
			return nil
		}
		s := make([]interface{}, len(k.ListValue.Values))
		for i, e := range k.ListValue.Values {
			s[i] = decodeValue(e)
		}
		return s
	default:
		return nil
	}
}

// ReadProperties reads Java-style %s=%s properties (no escaping)
func ReadProperties(reader io.Reader) (map[string]string, error) {
	properties := map[string]string{}
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		if equal := strings.Index(line, "="); equal >= 0 {
			if key := strings.TrimSpace(line[:equal]); len(key) > 0 {
				value := ""
				if len(line) > equal { value = strings.TrimSpace(line[equal+1:]) }
				properties[key] = value
			}
		}
	}
	return properties, scanner.Err() 
}

// WriteProperties writes Java-style %s=%s properties (no escaping)
func WriteProperties(writer io.Writer, props map[string]string) error {
	for k, v := range props {
		if _, err := fmt.Fprintf(writer, "%s=%s\n", k, v); err != nil { return err }
	}
	return nil
}