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
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"
)

// Exporter queues spans and log records and sends them, with the metrics, to the collector. Its methods are safe
// for concurrent use; a nil Exporter does nothing.
type Exporter struct {
	cfg      Config
	base     string
	resource resource
	scope    scope
	started  time.Time

	spans queue[spanData]
	logs  queue[logRecord]

	metricsMu   sync.Mutex
	instruments []*instrument

	failedSpans, failedLogs, failedMetrics atomic.Uint64

	closed  atomic.Bool
	stop    chan struct{}
	final   context.Context
	workers sync.WaitGroup
}

// queue is one signal's bounded queue: put never waits, and what does not fit is dropped and counted.
type queue[T any] struct {
	ch      chan T
	dropped atomic.Uint64
}

func (q *queue[T]) put(e *Exporter, v T) {
	if e.closed.Load() {
		q.dropped.Add(1)
		return
	}
	select {
	case q.ch <- v:
	default:
		q.dropped.Add(1)
	}
}

// Stats are what the exporter could not deliver: records dropped because a queue was full or the exporter shut
// down, and records whose request failed.
type Stats struct {
	DroppedSpans, DroppedLogs              uint64
	FailedSpans, FailedLogs, FailedMetrics uint64
}

// Stats are the exporter's counts so far; a host logs them after [Exporter.Shutdown].
func (e *Exporter) Stats() Stats {
	if e == nil {
		return Stats{}
	}
	return Stats{
		DroppedSpans: e.spans.dropped.Load(), DroppedLogs: e.logs.dropped.Load(),
		FailedSpans: e.failedSpans.Load(), FailedLogs: e.failedLogs.Load(), FailedMetrics: e.failedMetrics.Load(),
	}
}

// New checks cfg and starts the exporter's three senders, which run until [Exporter.Shutdown]. With an empty URL
// it returns nil and no error: no telemetry.
func New(cfg Config) (*Exporter, error) {
	if cfg.URL == "" {
		return nil, nil
	}
	cfg = cfg.withDefaults()
	base, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	attrs := []keyValue{{Key: "service.name", Value: stringValue(cfg.Service.Name)}}
	if cfg.Service.Version != "" {
		attrs = append(attrs, keyValue{Key: "service.version", Value: stringValue(cfg.Service.Version)})
	}
	if cfg.Service.Instance != "" {
		attrs = append(attrs, keyValue{Key: "service.instance.id", Value: stringValue(cfg.Service.Instance)})
	}
	e := &Exporter{
		cfg: cfg, base: base, resource: resource{Attributes: attrs},
		scope: scope{Name: "github.com/gematik/zero-lab/go/otlp"}, started: time.Now(),
		spans: queue[spanData]{ch: make(chan spanData, cfg.QueueSize)},
		logs:  queue[logRecord]{ch: make(chan logRecord, cfg.QueueSize)},
		stop:  make(chan struct{}),
	}
	e.workers.Add(3)
	go drain(e, &e.spans, &e.failedSpans, "/v1/traces", func(batch []spanData) any {
		return traceRequest{ResourceSpans: []resourceSpans{{Resource: e.resource, ScopeSpans: []scopeSpans{{Scope: e.scope, Spans: batch}}}}}
	})
	go drain(e, &e.logs, &e.failedLogs, "/v1/logs", func(batch []logRecord) any {
		return logsRequest{ResourceLogs: []resourceLogs{{Resource: e.resource, ScopeLogs: []scopeLogs{{Scope: e.scope, LogRecords: batch}}}}}
	})
	go e.exportMetrics()
	return e, nil
}

// drain sends q's records in batches of BatchSize, or what has come within Interval; after stop it sends what is
// left under the deadline Shutdown was given.
func drain[T any](e *Exporter, q *queue[T], failed *atomic.Uint64, path string, request func([]T) any) {
	defer e.workers.Done()
	ticker := time.NewTicker(e.cfg.Interval)
	defer ticker.Stop()
	batch := make([]T, 0, e.cfg.BatchSize)
	flush := func(ctx context.Context) {
		if len(batch) == 0 {
			return
		}
		if !e.send(ctx, path, request(batch)) {
			failed.Add(uint64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case v := <-q.ch:
			if batch = append(batch, v); len(batch) == e.cfg.BatchSize {
				flush(context.Background())
			}
		case <-ticker.C:
			flush(context.Background())
		case <-e.stop:
			for {
				select {
				case v := <-q.ch:
					if batch = append(batch, v); len(batch) == e.cfg.BatchSize {
						flush(e.final)
					}
				default:
					flush(e.final)
					return
				}
			}
		}
	}
}

func (e *Exporter) exportMetrics() {
	defer e.workers.Done()
	ticker := time.NewTicker(e.cfg.Interval)
	defer ticker.Stop()
	export := func(ctx context.Context) {
		request := metricsRequest{ResourceMetrics: []resourceMetrics{{Resource: e.resource, ScopeMetrics: []scopeMetrics{{Scope: e.scope, Metrics: e.snapshot(time.Now())}}}}}
		if !e.send(ctx, "/v1/metrics", request) {
			e.failedMetrics.Add(1)
		}
	}
	for {
		select {
		case <-ticker.C:
			export(context.Background())
		case <-e.stop:
			export(e.final)
			return
		}
	}
}

// send posts one request within Timeout and ctx; any answer but 2xx is a failure, logged without the body.
func (e *Exporter) send(ctx context.Context, path string, request any) bool {
	body, err := json.Marshal(request)
	if err != nil {
		e.cfg.Logger.Warn("otlp: a request did not encode", "path", path, "error", err)
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, e.cfg.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.base+path, bytes.NewReader(body))
	if err != nil {
		e.cfg.Logger.Warn("otlp: a request could not be made", "path", path, "error", err)
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.cfg.HTTPClient.Do(req)
	if err != nil {
		e.cfg.Logger.Warn("otlp: the collector was not reached", "path", path, "error", err)
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode/100 != 2 {
		e.cfg.Logger.Warn("otlp: the collector refused a request", "path", path, "status", resp.StatusCode)
		return false
	}
	return true
}

// Shutdown stops taking records and sends what is queued, and the metrics a last time, until ctx is done; a Job
// gives it its grace period. It returns ctx's error if the senders did not finish in time; what they could not
// send is in [Exporter.Stats]. A second Shutdown returns at once.
func (e *Exporter) Shutdown(ctx context.Context) error {
	if e == nil || !e.closed.CompareAndSwap(false, true) {
		return nil
	}
	e.final = ctx
	close(e.stop)
	done := make(chan struct{})
	go func() {
		e.workers.Wait()
		close(done)
	}()
	select {
	case <-done:
		// A record put while Shutdown began found the queue still open and was never sent.
		e.spans.dropped.Add(uint64(len(e.spans.ch)))
		e.logs.dropped.Add(uint64(len(e.logs.ch)))
		return nil
	case <-ctx.Done():
		return fmt.Errorf("otlp: shutdown: %w", ctx.Err())
	}
}
