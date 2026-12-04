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
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// SpanKind is OTLP's span kind.
type SpanKind int

// The kinds.
const (
	SpanInternal SpanKind = 1
	SpanServer   SpanKind = 2
	SpanClient   SpanKind = 3
	SpanProducer SpanKind = 4
	SpanConsumer SpanKind = 5
)

// SpanContext is the W3C trace context of a span: its trace, its own ID and whether it is sampled.
type SpanContext struct {
	TraceID [16]byte
	SpanID  [8]byte
	Sampled bool
}

// Valid says whether both IDs are set; W3C forbids all zeros.
func (sc SpanContext) Valid() bool {
	return sc.TraceID != [16]byte{} && sc.SpanID != [8]byte{}
}

// Traceparent is the span context as W3C's traceparent header, version 00.
func (sc SpanContext) Traceparent() string {
	flags := "00"
	if sc.Sampled {
		flags = "01"
	}
	return "00-" + hex.EncodeToString(sc.TraceID[:]) + "-" + hex.EncodeToString(sc.SpanID[:]) + "-" + flags
}

// ParseTraceparent reads a traceparent header (W3C Trace Context, level 1): version 00 exactly, a later version by
// its first four fields; lowercase hex; IDs not all zeros; version ff is invalid.
func ParseTraceparent(header string) (SpanContext, bool) {
	const length = 55
	if len(header) < length || (len(header) > length && (header[:2] == "00" || header[length] != '-')) {
		return SpanContext{}, false
	}
	if header[2] != '-' || header[35] != '-' || header[52] != '-' || header[:2] == "ff" {
		return SpanContext{}, false
	}
	var version [1]byte
	var flags [1]byte
	var sc SpanContext
	if !lowerHex(version[:], header[0:2]) || !lowerHex(sc.TraceID[:], header[3:35]) ||
		!lowerHex(sc.SpanID[:], header[36:52]) || !lowerHex(flags[:], header[53:55]) || !sc.Valid() {
		return SpanContext{}, false
	}
	sc.Sampled = flags[0]&1 == 1
	return sc, true
}

func lowerHex(dst []byte, s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	_, err := hex.Decode(dst, []byte(s))
	return err == nil
}

type spanKey struct{}

// ContextWithSpanContext returns ctx carrying sc as the current span context, as [Extract] does with a remote one.
func ContextWithSpanContext(ctx context.Context, sc SpanContext) context.Context {
	return context.WithValue(ctx, spanKey{}, sc)
}

// SpanContextFrom is the span context ctx carries, from a span started with it or extracted into it.
func SpanContextFrom(ctx context.Context) (SpanContext, bool) {
	sc, ok := ctx.Value(spanKey{}).(SpanContext)
	return sc, ok && sc.Valid()
}

// Extract returns ctx with the span context of header's traceparent, if it has a valid one; tracestate is not kept.
func Extract(ctx context.Context, header http.Header) context.Context {
	if sc, ok := ParseTraceparent(header.Get("traceparent")); ok {
		return ContextWithSpanContext(ctx, sc)
	}
	return ctx
}

// Inject sets header's traceparent to ctx's span context, if it carries one.
func Inject(ctx context.Context, header http.Header) {
	if sc, ok := SpanContextFrom(ctx); ok {
		header.Set("traceparent", sc.Traceparent())
	}
}

// Span is a span in progress. A nil Span, from a nil Exporter, does nothing.
type Span struct {
	exporter *Exporter
	context  SpanContext
	parent   [8]byte
	name     string
	kind     SpanKind
	start    time.Time

	mu     sync.Mutex
	attrs  []slog.Attr
	failed string
	ended  bool
}

// Context is the span's context, for a log record or an outgoing request.
func (s *Span) Context() SpanContext {
	if s == nil {
		return SpanContext{}
	}
	return s.context
}

// SetAttrs adds attributes to the span.
func (s *Span) SetAttrs(attrs ...slog.Attr) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.attrs = append(s.attrs, attrs...)
}

// Fail marks the span as failed, with reason as the status's message: a value from a set the code chooses, never
// an error's text with data from a request.
func (s *Span) Fail(reason string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if reason == "" {
		reason = "failed"
	}
	s.failed = reason
}

// End ends the span and queues it; a second End does nothing.
func (s *Span) End() {
	if s == nil {
		return
	}
	end := time.Now()
	s.mu.Lock()
	if s.ended {
		s.mu.Unlock()
		return
	}
	s.ended = true
	data := spanData{
		TraceID:           hex.EncodeToString(s.context.TraceID[:]),
		SpanID:            hex.EncodeToString(s.context.SpanID[:]),
		Name:              cut(s.name),
		Kind:              s.kind,
		StartTimeUnixNano: nanos(s.start),
		EndTimeUnixNano:   nanos(end),
		Attributes:        attributes("", s.attrs, nil),
	}
	if s.failed != "" {
		data.Status = &status{Code: 2, Message: cut(s.failed)}
	}
	s.mu.Unlock()
	if s.parent != [8]byte{} {
		data.ParentSpanID = hex.EncodeToString(s.parent[:])
	}
	if s.context.Sampled {
		s.exporter.spans.put(s.exporter, data)
	}
}

// Start begins a span named name as a child of ctx's span context, or of a new trace, and returns ctx carrying it.
// A span under a remote parent that is not sampled is not exported, but its context still propagates. With a nil
// Exporter it returns ctx and a nil Span.
func (e *Exporter) Start(ctx context.Context, name string, kind SpanKind, attrs ...slog.Attr) (context.Context, *Span) {
	if e == nil {
		return ctx, nil
	}
	span := &Span{exporter: e, name: name, kind: kind, start: time.Now(), attrs: attrs}
	if parent, ok := SpanContextFrom(ctx); ok {
		span.context.TraceID, span.parent, span.context.Sampled = parent.TraceID, parent.SpanID, parent.Sampled
	} else {
		rand.Read(span.context.TraceID[:])
		span.context.Sampled = true
	}
	rand.Read(span.context.SpanID[:])
	return ContextWithSpanContext(ctx, span.context), span
}

// Middleware serves next inside a server span named route, the parent taken from the request's traceparent. The
// span records the method, one of HTTP's or _OTHER, and the status code; a 5xx fails it. route is the handler's
// name, never the request's path, so that the span names stay a set the code fixes.
func (e *Exporter) Middleware(route string, next http.Handler) http.Handler {
	if e == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, span := e.Start(Extract(r.Context(), r.Header), route, SpanServer,
			slog.String("http.request.method", method(r.Method)), slog.String("http.route", route))
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			span.SetAttrs(slog.Int("http.response.status_code", recorder.status))
			if recorder.status >= 500 {
				span.Fail(strconv.Itoa(recorder.status))
			}
			span.End()
		}()
		next.ServeHTTP(recorder, r.WithContext(ctx))
	})
}

func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch,
		http.MethodDelete, http.MethodConnect, http.MethodOptions, http.MethodTrace:
		return m
	}
	return "_OTHER"
}

type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (r *statusRecorder) WriteHeader(status int) {
	if !r.written {
		r.status, r.written = status, true
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	r.written = true
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the writer's Flush and the like.
func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
