// Copyright (Change Date see Readme), gematik GmbH
//
// Licensed under the EUPL, Version 1.2 or - as soon they will be approved by the
// European Commission – subsequent versions of the EUPL (the "Licence").
// You may not use this work except in compliance with the Licence.
//
// You find a copy of the Licence in the "Licence" file or at
// https://joinup.ec.europa.eu/collection/eupl/eupl-text-eupl-12
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the Licence is distributed on an "AS IS" basis,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either expressed or implied.
// In case of changes by gematik find details in the "Readme" file.
//
// See the Licence for the specific language governing permissions and limitations under the Licence.
//
// *******
//
// For additional notes and disclaimer from gematik and in case of changes by gematik,
// find details in the "Readme" file.

package otlp

import (
	"fmt"
	"log/slog"
	"strconv"
	"time"
	"unicode/utf8"
)

// The bounds of what one record carries: attributes past maxAttrs are left out, and a string value is cut at
// maxValueLen bytes, on a character boundary.
const (
	maxAttrs    = 64
	maxValueLen = 4096
)

// The OTLP/JSON shapes (opentelemetry-proto, the JSON mapping of protobuf): field names in lowerCamelCase, 64-bit
// integers as strings, trace and span IDs in hex, enums as numbers.

type anyValue struct {
	StringValue *string   `json:"stringValue,omitzero"`
	BoolValue   *bool     `json:"boolValue,omitzero"`
	IntValue    *string   `json:"intValue,omitzero"`
	DoubleValue *float64  `json:"doubleValue,omitzero"`
	ArrayValue  *anyArray `json:"arrayValue,omitzero"`
}

type anyArray struct {
	Values []anyValue `json:"values"`
}

type keyValue struct {
	Key   string   `json:"key"`
	Value anyValue `json:"value"`
}

type resource struct {
	Attributes []keyValue `json:"attributes"`
}

type scope struct {
	Name    string `json:"name"`
	Version string `json:"version,omitzero"`
}

type traceRequest struct {
	ResourceSpans []resourceSpans `json:"resourceSpans"`
}

type resourceSpans struct {
	Resource   resource     `json:"resource"`
	ScopeSpans []scopeSpans `json:"scopeSpans"`
}

type scopeSpans struct {
	Scope scope      `json:"scope"`
	Spans []spanData `json:"spans"`
}

type spanData struct {
	TraceID           string     `json:"traceId"`
	SpanID            string     `json:"spanId"`
	ParentSpanID      string     `json:"parentSpanId,omitzero"`
	Name              string     `json:"name"`
	Kind              SpanKind   `json:"kind"`
	StartTimeUnixNano string     `json:"startTimeUnixNano"`
	EndTimeUnixNano   string     `json:"endTimeUnixNano"`
	Attributes        []keyValue `json:"attributes,omitzero"`
	Status            *status    `json:"status,omitzero"`
}

type status struct {
	Code    int    `json:"code"`
	Message string `json:"message,omitzero"`
}

type logsRequest struct {
	ResourceLogs []resourceLogs `json:"resourceLogs"`
}

type resourceLogs struct {
	Resource  resource    `json:"resource"`
	ScopeLogs []scopeLogs `json:"scopeLogs"`
}

type scopeLogs struct {
	Scope      scope       `json:"scope"`
	LogRecords []logRecord `json:"logRecords"`
}

type logRecord struct {
	TimeUnixNano         string     `json:"timeUnixNano"`
	ObservedTimeUnixNano string     `json:"observedTimeUnixNano"`
	SeverityNumber       int        `json:"severityNumber"`
	SeverityText         string     `json:"severityText"`
	Body                 anyValue   `json:"body"`
	Attributes           []keyValue `json:"attributes,omitzero"`
	TraceID              string     `json:"traceId,omitzero"`
	SpanID               string     `json:"spanId,omitzero"`
	EventName            string     `json:"eventName,omitzero"`
}

type metricsRequest struct {
	ResourceMetrics []resourceMetrics `json:"resourceMetrics"`
}

type resourceMetrics struct {
	Resource     resource       `json:"resource"`
	ScopeMetrics []scopeMetrics `json:"scopeMetrics"`
}

type scopeMetrics struct {
	Scope   scope    `json:"scope"`
	Metrics []metric `json:"metrics"`
}

type metric struct {
	Name        string     `json:"name"`
	Unit        string     `json:"unit,omitzero"`
	Description string     `json:"description,omitzero"`
	Sum         *sumData   `json:"sum,omitzero"`
	Gauge       *gaugeData `json:"gauge,omitzero"`
	Histogram   *histData  `json:"histogram,omitzero"`
}

// cumulative is AGGREGATION_TEMPORALITY_CUMULATIVE.
const cumulative = 2

type sumData struct {
	DataPoints             []numberPoint `json:"dataPoints"`
	AggregationTemporality int           `json:"aggregationTemporality"`
	IsMonotonic            bool          `json:"isMonotonic"`
}

type gaugeData struct {
	DataPoints []numberPoint `json:"dataPoints"`
}

type numberPoint struct {
	Attributes        []keyValue `json:"attributes,omitzero"`
	StartTimeUnixNano string     `json:"startTimeUnixNano,omitzero"`
	TimeUnixNano      string     `json:"timeUnixNano"`
	AsInt             *string    `json:"asInt,omitzero"`
	AsDouble          *float64   `json:"asDouble,omitzero"`
}

type histData struct {
	DataPoints             []histPoint `json:"dataPoints"`
	AggregationTemporality int         `json:"aggregationTemporality"`
}

type histPoint struct {
	Attributes        []keyValue `json:"attributes,omitzero"`
	StartTimeUnixNano string     `json:"startTimeUnixNano"`
	TimeUnixNano      string     `json:"timeUnixNano"`
	Count             string     `json:"count"`
	Sum               float64    `json:"sum"`
	BucketCounts      []string   `json:"bucketCounts"`
	ExplicitBounds    []float64  `json:"explicitBounds"`
}

func nanos(t time.Time) string {
	return strconv.FormatInt(t.UnixNano(), 10)
}

func stringValue(s string) anyValue {
	s = cut(s)
	return anyValue{StringValue: &s}
}

func intValue(n int64) anyValue {
	s := strconv.FormatInt(n, 10)
	return anyValue{IntValue: &s}
}

// cut shortens s to maxValueLen bytes without splitting a character.
func cut(s string) string {
	if len(s) <= maxValueLen {
		return s
	}
	end := maxValueLen
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

// attributes converts slog attributes to OTLP's, groups flattened with dotted keys, at most maxAttrs; prefix is
// the groups the attributes are in.
func attributes(prefix string, attrs []slog.Attr, out []keyValue) []keyValue {
	for _, attr := range attrs {
		if len(out) >= maxAttrs {
			break
		}
		value := attr.Value.Resolve()
		key := attr.Key
		if prefix != "" && key != "" {
			key = prefix + "." + key
		} else if key == "" {
			key = prefix
		}
		if value.Kind() == slog.KindGroup {
			out = attributes(key, value.Group(), out)
			continue
		}
		if key == "" {
			continue
		}
		out = append(out, keyValue{Key: key, Value: convert(value)})
	}
	return out
}

func convert(value slog.Value) anyValue {
	switch value.Kind() {
	case slog.KindString:
		return stringValue(value.String())
	case slog.KindInt64:
		return intValue(value.Int64())
	case slog.KindUint64:
		if u := value.Uint64(); u <= 1<<63-1 {
			return intValue(int64(u))
		}
		return stringValue(strconv.FormatUint(value.Uint64(), 10))
	case slog.KindFloat64:
		f := value.Float64()
		return anyValue{DoubleValue: &f}
	case slog.KindBool:
		b := value.Bool()
		return anyValue{BoolValue: &b}
	case slog.KindDuration:
		return stringValue(value.Duration().String())
	case slog.KindTime:
		return stringValue(value.Time().UTC().Format(time.RFC3339Nano))
	default:
		if err, ok := value.Any().(error); ok {
			return stringValue(err.Error())
		}
		return stringValue(fmt.Sprint(value.Any()))
	}
}
