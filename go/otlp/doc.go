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

// Package otlp exports a server's spans, log records and metrics to one OpenTelemetry collector over OTLP/HTTP
// with JSON bodies, on the standard library alone (servers.md rule 14).
//
// A command builds one [Exporter] at start from its configuration ([ConfigFromHost]) and hands its parts to the
// code that reports: [Exporter.Handler] wraps the command's slog handler, [Exporter.Start] begins a span,
// [Exporter.Counter], [Exporter.Histogram] and [Exporter.Gauge] make instruments. A library does not import this
// package: it declares the one method it calls, with attributes as [log/slog.Attr], such as
//
//	type counter interface{ Add(ctx context.Context, n int64, attrs ...slog.Attr) }
//
// and the command passes the instrument. Without an endpoint [New] returns a nil *Exporter, and every method of a
// nil Exporter, Span or instrument does nothing: the program works unchanged, without telemetry.
//
// Recording never waits: each signal has a bounded queue, and a record that finds it full is dropped and counted
// ([Stats], and the metric otlp.exporter.dropped). Batches go out by size or interval; metrics are cumulative and
// go out at each interval. [Exporter.Shutdown] flushes what is queued within the caller's deadline, as a Job that
// ends needs. Attribute sets of an instrument are bounded: past [Config.MaxSeries] a value counts in one overflow
// series (otel.metric.overflow=true), so whoever chooses attribute values cannot choose the server's memory.
//
// Trace context is W3C's: [Extract] reads traceparent from a request, [Inject] writes it on an outgoing one, and log
// records carry the trace and span of their context.
package otlp
