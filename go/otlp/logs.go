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
	"encoding/hex"
	"log/slog"
	"strings"
	"time"
)

// EventNameKey is the attribute that names an event, a security event among them: a record that carries it is
// exported with it as the log record's eventName, not as an attribute.
const EventNameKey = "event.name"

// Event is the attribute that makes a log record the event name, such as Event("authserver.login.failed").
func Event(name string) slog.Attr {
	return slog.String(EventNameKey, name)
}

// Handler returns a handler that writes each record through next, the command's (the JSON handler on stdout), and
// also queues it for export, with the trace and span of its context. next sees the trace and span as the attributes
// trace_id and span_id, so that stdout's lines correlate too. next's level is the level of both: a record next does
// not take is not exported either. A nil Exporter returns next.
func (e *Exporter) Handler(next slog.Handler) slog.Handler {
	if e == nil {
		return next
	}
	return &handler{exporter: e, next: next}
}

type handler struct {
	exporter *Exporter
	next     slog.Handler
	// attrs are those of WithAttrs, converted with the groups open when they were added.
	attrs  []keyValue
	event  string
	groups []string
}

func (h *handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *handler) Handle(ctx context.Context, record slog.Record) error {
	sc, traced := SpanContextFrom(ctx)
	out := record
	if traced {
		out = record.Clone()
		out.AddAttrs(slog.String("trace_id", hex.EncodeToString(sc.TraceID[:])),
			slog.String("span_id", hex.EncodeToString(sc.SpanID[:])))
	}
	err := h.next.Handle(ctx, out)

	data := logRecord{
		TimeUnixNano:         nanos(record.Time),
		ObservedTimeUnixNano: nanos(time.Now()),
		SeverityNumber:       severity(record.Level),
		SeverityText:         record.Level.String(),
		Body:                 stringValue(record.Message),
		EventName:            h.event,
	}
	if record.Time.IsZero() {
		data.TimeUnixNano = data.ObservedTimeUnixNano
	}
	if traced {
		data.TraceID = hex.EncodeToString(sc.TraceID[:])
		data.SpanID = hex.EncodeToString(sc.SpanID[:])
	}
	data.Attributes = append(data.Attributes, h.attrs...)
	prefix := strings.Join(h.groups, ".")
	record.Attrs(func(attr slog.Attr) bool {
		if attr.Key == EventNameKey && len(h.groups) == 0 && attr.Value.Kind() == slog.KindString {
			data.EventName = cut(attr.Value.String())
			return true
		}
		data.Attributes = attributes(prefix, []slog.Attr{attr}, data.Attributes)
		return len(data.Attributes) < maxAttrs
	})
	h.exporter.logs.put(h.exporter, data)
	return err
}

func (h *handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	clone := *h
	clone.next = h.next.WithAttrs(attrs)
	clone.attrs = append([]keyValue(nil), h.attrs...)
	prefix := strings.Join(h.groups, ".")
	for _, attr := range attrs {
		if attr.Key == EventNameKey && len(h.groups) == 0 && attr.Value.Kind() == slog.KindString {
			clone.event = cut(attr.Value.String())
			continue
		}
		clone.attrs = attributes(prefix, []slog.Attr{attr}, clone.attrs)
	}
	return &clone
}

func (h *handler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	clone := *h
	clone.next = h.next.WithGroup(name)
	clone.groups = append(append([]string(nil), h.groups...), name)
	return &clone
}

// severity maps slog's levels onto OTLP's severity numbers: DEBUG 5, INFO 9, WARN 13, ERROR 17, and the levels
// between them in step, within 1 to 24.
func severity(level slog.Level) int {
	return min(max(int(level)+9, 1), 24)
}
