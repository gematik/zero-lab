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
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// collector is a test collector: it keeps each request's decoded body by path, and answers with status, or waits
// for release first if it is set.
type collector struct {
	mu       sync.Mutex
	requests map[string][]map[string]any
	status   int
	release  chan struct{}
}

func newCollector(t *testing.T) (*collector, *httptest.Server) {
	t.Helper()
	c := &collector{requests: map[string][]map[string]any{}, status: http.StatusOK}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.release != nil {
			<-c.release
		}
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		if err := json.Unmarshal(body, &decoded); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		c.mu.Lock()
		c.requests[r.URL.Path] = append(c.requests[r.URL.Path], decoded)
		c.mu.Unlock()
		w.WriteHeader(c.status)
	}))
	t.Cleanup(server.Close)
	return c, server
}

// records are the items at the end of path in every request of signal, such as the spans of /v1/traces.
func (c *collector) records(signal string, path ...string) []map[string]any {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []map[string]any
	for _, request := range c.requests[signal] {
		out = append(out, walk(request, path)...)
	}
	return out
}

func walk(node any, path []string) []map[string]any {
	if len(path) == 0 {
		if m, ok := node.(map[string]any); ok {
			return []map[string]any{m}
		}
		return nil
	}
	key, rest := path[0], path[1:]
	var out []map[string]any
	if m, ok := node.(map[string]any); ok {
		switch next := m[key].(type) {
		case []any:
			for _, item := range next {
				out = append(out, walk(item, rest)...)
			}
		case map[string]any:
			out = walk(next, rest)
		}
	}
	return out
}

func exporter(t *testing.T, server *httptest.Server, change func(*Config)) *Exporter {
	t.Helper()
	cfg := Config{
		URL: server.URL, HTTPClient: server.Client(), Service: Service{Name: "test", Version: "1.2.3"},
		Interval: time.Hour, Logger: slog.New(slog.DiscardHandler),
	}
	if change != nil {
		change(&cfg)
	}
	e, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func attr(record map[string]any, key string) any {
	for _, kv := range walk(record, []string{"attributes"}) {
		if kv["key"] == key {
			value, _ := kv["value"].(map[string]any)
			for _, v := range value {
				return v
			}
		}
	}
	return nil
}

// TASK-497 #1: spans, log records (a security event as a record with eventName) and metrics go to one endpoint as
// OTLP/JSON: hex IDs, a child under its parent, the record in its span's trace, 64-bit numbers as strings, the
// service as the resource.
func TestTASK497SpansLogRecordsAndMetricsArePushedAsOTLPJSON(t *testing.T) {
	c, server := newCollector(t)
	e := exporter(t, server, nil)
	var stdout bytes.Buffer
	logger := slog.New(e.Handler(slog.NewJSONHandler(&stdout, nil)))

	ctx, parent := e.Start(context.Background(), "login", SpanServer, slog.String("client", "app"))
	child, span := e.Start(ctx, "token", SpanInternal)
	logger.WarnContext(child, "login refused", Event("authserver.login.failed"), slog.String("reason", "pkce"))
	span.Fail("pkce")
	span.End()
	parent.End()
	e.Counter("authserver.logins", "{login}", "").Add(ctx, 3, slog.String("outcome", "refused"))
	e.Histogram("authserver.login.duration", "s", "").Record(ctx, 0.02)
	e.Gauge("authserver.sessions", "{session}", "").Record(ctx, 7)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}

	spans := c.records("/v1/traces", "resourceSpans", "scopeSpans", "spans")
	if len(spans) != 2 {
		t.Fatalf("%d spans", len(spans))
	}
	tokenSpan, loginSpan := spans[0], spans[1]
	if id, _ := loginSpan["traceId"].(string); len(id) != 32 || tokenSpan["traceId"] != id {
		t.Errorf("trace IDs %v %v", loginSpan["traceId"], tokenSpan["traceId"])
	}
	if tokenSpan["parentSpanId"] != loginSpan["spanId"] || loginSpan["parentSpanId"] != nil {
		t.Errorf("parent %v of %v", tokenSpan["parentSpanId"], loginSpan["spanId"])
	}
	if status, _ := tokenSpan["status"].(map[string]any); status["code"] != 2.0 || status["message"] != "pkce" {
		t.Errorf("status %v", tokenSpan["status"])
	}
	if attr(loginSpan, "client") != "app" || loginSpan["kind"] != 2.0 {
		t.Errorf("login span %v", loginSpan)
	}

	logs := c.records("/v1/logs", "resourceLogs", "scopeLogs", "logRecords")
	if len(logs) != 1 {
		t.Fatalf("%d log records", len(logs))
	}
	record := logs[0]
	if record["eventName"] != "authserver.login.failed" || attr(record, EventNameKey) != nil {
		t.Errorf("event %v", record)
	}
	if record["traceId"] != tokenSpan["traceId"] || record["spanId"] != tokenSpan["spanId"] || record["severityNumber"] != 13.0 {
		t.Errorf("record %v", record)
	}
	if !strings.Contains(stdout.String(), `"trace_id":"`+tokenSpan["traceId"].(string)) {
		t.Errorf("stdout %s", stdout.String())
	}

	resources := c.records("/v1/traces", "resourceSpans", "resource")
	if len(resources) != 1 || attr(resources[0], "service.name") != "test" || attr(resources[0], "service.version") != "1.2.3" {
		t.Errorf("resource %v", resources[0])
	}
	metrics := map[string]map[string]any{}
	for _, m := range c.records("/v1/metrics", "resourceMetrics", "scopeMetrics", "metrics") {
		metrics[m["name"].(string)] = m
	}
	points := walk(metrics["authserver.logins"], []string{"sum", "dataPoints"})
	if len(points) != 1 || points[0]["asInt"] != "3" || attr(points[0], "outcome") != "refused" {
		t.Errorf("counter %v", metrics["authserver.logins"])
	}
	if h := walk(metrics["authserver.login.duration"], []string{"histogram", "dataPoints"}); len(h) != 1 || h[0]["count"] != "1" {
		t.Errorf("histogram %v", metrics["authserver.login.duration"])
	}
	if g := walk(metrics["authserver.sessions"], []string{"gauge", "dataPoints"}); len(g) != 1 || g[0]["asDouble"] != 7.0 {
		t.Errorf("gauge %v", metrics["authserver.sessions"])
	}
	if _, ok := metrics["otlp.exporter.dropped"]; !ok {
		t.Error("the exporter's own counts are missing")
	}
}

// TASK-497 #2: recording never waits: with the collector stalled and the queue full, records are dropped and
// counted, and the calls return at once.
func TestTASK497AFullQueueDropsAndCountsAndRecordingNeverWaits(t *testing.T) {
	c, server := newCollector(t)
	c.release = make(chan struct{})
	e := exporter(t, server, func(cfg *Config) { cfg.QueueSize, cfg.BatchSize = 4, 1 })
	logger := slog.New(e.Handler(slog.NewJSONHandler(io.Discard, nil)))
	began := time.Now()
	for range 1000 {
		logger.Info("x")
		_, span := e.Start(context.Background(), "s", SpanInternal)
		span.End()
	}
	if took := time.Since(began); took > time.Second {
		t.Errorf("recording took %v with the collector stalled", took)
	}
	stats := e.Stats()
	if stats.DroppedLogs < 900 || stats.DroppedSpans < 900 {
		t.Errorf("%+v", stats)
	}
	close(c.release)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
}

// TASK-497 #3: Shutdown sends what is queued, without waiting for the interval; with the collector stalled it
// returns when its deadline passes, and counts what it could not send.
func TestTASK497ShutdownFlushesWithinTheGracePeriod(t *testing.T) {
	c, server := newCollector(t)
	e := exporter(t, server, nil)
	logger := slog.New(e.Handler(slog.NewJSONHandler(io.Discard, nil)))
	for range 3 {
		logger.Info("job step")
	}
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(c.records("/v1/logs", "resourceLogs", "scopeLogs", "logRecords")); n != 3 {
		t.Errorf("%d of 3 records sent", n)
	}
	logger.Info("after shutdown")
	if e.Stats().DroppedLogs != 1 {
		t.Errorf("a record after Shutdown: %+v", e.Stats())
	}

	stalled, stalledServer := newCollector(t)
	stalled.release = make(chan struct{})
	defer close(stalled.release)
	e = exporter(t, stalledServer, nil)
	slog.New(e.Handler(slog.NewJSONHandler(io.Discard, nil))).Info("never sent")
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	began := time.Now()
	if err := e.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("shutdown: %v", err)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("shutdown took %v past a 200 ms grace period", took)
	}
}

// TASK-497 #5: without an endpoint there is no exporter, and every call on it does nothing: the program works
// unchanged.
func TestTASK497WithoutAnEndpointTheProgramWorksUnchanged(t *testing.T) {
	cfg, err := ConfigFromHost(host(t, map[string]string{}), HostVariables("APP"), Service{Name: "app"})
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(cfg)
	if err != nil || e != nil {
		t.Fatalf("%v %v", e, err)
	}
	next := slog.DiscardHandler
	if e.Handler(next) != next {
		t.Error("the handler is not the command's")
	}
	ctx, span := e.Start(context.Background(), "s", SpanServer)
	span.SetAttrs(slog.Int("n", 1))
	span.Fail("x")
	span.End()
	if span.Context().Valid() || ctx != context.Background() {
		t.Error("a span without an exporter")
	}
	e.Counter("c", "", "").Add(ctx, 1)
	e.Gauge("g", "", "").Record(ctx, 1)
	e.Histogram("h", "", "").Record(ctx, 1)
	handler := http.NotFoundHandler()
	if e.Middleware("r", handler) == nil || e.Shutdown(ctx) != nil || e.Stats() != (Stats{}) {
		t.Error("a nil exporter did something")
	}
	if !strings.Contains(cfg.LogValue().String(), "no telemetry") {
		t.Errorf("start report %v", cfg.LogValue())
	}
}

// TASK-497 #6 (servers.md rule 14's bounded labels): an instrument keeps at most MaxSeries attribute sets; every
// further one counts in the overflow series.
func TestTASK497AttributeSetsAreBounded(t *testing.T) {
	c, server := newCollector(t)
	e := exporter(t, server, func(cfg *Config) { cfg.MaxSeries = 2 })
	counter := e.Counter("requests", "{request}", "")
	for _, path := range []string{"/a", "/b", "/c", "/d", "/a"} {
		counter.Add(context.Background(), 1, slog.String("path", path))
	}
	if again := e.Counter("requests", "", ""); again.in != counter.in {
		t.Error("one name is not one instrument")
	}
	if other := e.Gauge("requests", "", ""); other.in != nil {
		t.Error("a name of another kind records")
	}
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	var points []map[string]any
	for _, m := range c.records("/v1/metrics", "resourceMetrics", "scopeMetrics", "metrics") {
		if m["name"] == "requests" {
			points = walk(m, []string{"sum", "dataPoints"})
		}
	}
	if len(points) != 3 || attr(points[2], "otel.metric.overflow") != true || points[2]["asInt"] != "2" || points[0]["asInt"] != "2" {
		t.Errorf("%v", points)
	}
}

// A collector that answers an error leaves the records counted as failed, never retried without bound.
func TestTASK497ARefusedRequestIsCountedAsFailed(t *testing.T) {
	c, server := newCollector(t)
	c.status = http.StatusServiceUnavailable
	e := exporter(t, server, nil)
	slog.New(e.Handler(slog.NewJSONHandler(io.Discard, nil))).Info("x")
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stats := e.Stats(); stats.FailedLogs != 1 || stats.FailedMetrics != 1 {
		t.Errorf("%+v", stats)
	}
}

// W3C Trace Context: traceparent is read strictly and written in version 00; Extract and Inject carry it, and the
// middleware continues the caller's trace, records the method from a fixed set and fails a 5xx.
func TestW3CTraceContextIsReadStrictlyAndCarried(t *testing.T) {
	const valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
	sc, ok := ParseTraceparent(valid)
	if !ok || !sc.Sampled || sc.Traceparent() != valid {
		t.Fatalf("%v %v", sc, ok)
	}
	for _, bad := range []string{
		"", "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
		"00-00000000000000000000000000000000-00f067aa0ba902b7-01",
		"00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
		"ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		valid + "-extra", "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
		"0g-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
	} {
		if _, ok := ParseTraceparent(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, ok := ParseTraceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-later"); !ok {
		t.Error("a later version is read by its first fields")
	}
	header := http.Header{}
	Inject(Extract(context.Background(), http.Header{"Traceparent": {valid}}), header)
	if header.Get("traceparent") != valid {
		t.Errorf("%v", header)
	}

	c, server := newCollector(t)
	e := exporter(t, server, nil)
	handler := e.Middleware("token", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	request := httptest.NewRequest("FOO", "/token?code=secret", nil)
	request.Header.Set("traceparent", valid)
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	spans := c.records("/v1/traces", "resourceSpans", "scopeSpans", "spans")
	if len(spans) != 1 {
		t.Fatalf("%d spans", len(spans))
	}
	span := spans[0]
	if span["traceId"] != "4bf92f3577b34da6a3ce929d0e0e4736" || span["parentSpanId"] != "00f067aa0ba902b7" || span["name"] != "token" {
		t.Errorf("%v", span)
	}
	if attr(span, "http.request.method") != "_OTHER" || attr(span, "http.response.status_code") != "502" {
		t.Errorf("%v", span)
	}
	if status, _ := span["status"].(map[string]any); status["code"] != 2.0 {
		t.Errorf("%v", span)
	}
}

// A span under a remote parent that is not sampled is not exported, but propagates.
func TestW3CTraceContextAnUnsampledParentIsNotExported(t *testing.T) {
	c, server := newCollector(t)
	e := exporter(t, server, nil)
	parent, _ := ParseTraceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00")
	ctx, span := e.Start(ContextWithSpanContext(context.Background(), parent), "s", SpanClient)
	span.End()
	header := http.Header{}
	Inject(ctx, header)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := len(c.records("/v1/traces", "resourceSpans", "scopeSpans", "spans")); n != 0 || !strings.HasSuffix(header.Get("traceparent"), "-00") {
		t.Errorf("%d spans, %v", n, header)
	}
}

func FuzzParseTraceparent(f *testing.F) {
	f.Add("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	f.Add("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-later")
	f.Add("ff-00000000000000000000000000000000-0000000000000000-00")
	f.Fuzz(func(t *testing.T, header string) {
		sc, ok := ParseTraceparent(header)
		if !ok {
			return
		}
		if !sc.Valid() {
			t.Fatalf("%q: an invalid context accepted", header)
		}
		again, ok := ParseTraceparent(sc.Traceparent())
		if !ok || again != sc {
			t.Fatalf("%q: %v does not round-trip", header, sc)
		}
	})
}

// host is a Host over a map of variables and the real file system.
func host(t *testing.T, env map[string]string) Host {
	t.Helper()
	return Host{
		Getenv:   func(name string) string { return env[name] },
		ReadFile: os.ReadFile,
		Stat:     os.Stat,
		Logger:   slog.New(slog.DiscardHandler),
	}
}

// servers.md rule 29: the collector's URL is the mode, checked at start: https verified, http on a loopback
// address, elsewhere only with the operator's acceptance written exactly "true"; no credentials in the URL; TLS
// material that is not what it says stops the start, naming the variable.
func TestServerRule29TheCollectorsURLIsCheckedAtStart(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string, mode os.FileMode) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		return path
	}
	notPEM := write("ca.txt", "not a certificate", 0o644)
	key := write("key.pem", "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----\n", 0o620)
	for _, test := range []struct {
		env  map[string]string
		says string
	}{
		{map[string]string{"APP_OTLP_URL": "http://10.0.0.7:4318"}, "acceptance"},
		{map[string]string{"APP_OTLP_URL": "http://10.0.0.7:4318", "APP_OTLP_PLAINTEXT_ACCEPTED": "TRUE"}, "acceptance"},
		{map[string]string{"APP_OTLP_URL": "http://localhost:4318"}, "acceptance"},
		{map[string]string{"APP_OTLP_URL": "ftp://collector"}, "scheme"},
		{map[string]string{"APP_OTLP_URL": "https://user@collector"}, "no credentials"},
		{map[string]string{"APP_OTLP_URL": "https://collector?x=1"}, "no credentials"},
		{map[string]string{"APP_OTLP_URL": "https://collector", "APP_OTLP_TLS_CA_PATH": notPEM}, "APP_OTLP_TLS_CA_PATH"},
		{map[string]string{"APP_OTLP_URL": "https://collector", "APP_OTLP_TLS_CA_PATH": filepath.Join(dir, "missing")}, "APP_OTLP_TLS_CA_PATH"},
		{map[string]string{"APP_OTLP_URL": "https://collector", "APP_OTLP_TLS_CERT_PATH": notPEM}, "together"},
		{map[string]string{"APP_OTLP_URL": "https://collector", "APP_OTLP_TLS_CERT_PATH": notPEM, "APP_OTLP_TLS_KEY_PATH": key}, "rule 27"},
	} {
		_, err := ConfigFromHost(host(t, test.env), HostVariables("APP"), Service{Name: "app"})
		if err == nil || !strings.Contains(err.Error(), test.says) {
			t.Errorf("%v: %v, want %q", test.env, err, test.says)
		}
	}
	for _, env := range []map[string]string{
		{"APP_OTLP_URL": "http://127.0.0.1:4318"},
		{"APP_OTLP_URL": "http://[::1]:4318/"},
		{"APP_OTLP_URL": "http://collector.monitoring:4318", "APP_OTLP_PLAINTEXT_ACCEPTED": "true"},
		{"APP_OTLP_URL": "https://collector.monitoring:4318"},
	} {
		cfg, err := ConfigFromHost(host(t, env), HostVariables("APP"), Service{Name: "app"})
		if err != nil {
			t.Errorf("%v: %v", env, err)
			continue
		}
		e, err := New(cfg)
		if err != nil || e == nil {
			t.Errorf("%v: %v", env, err)
			continue
		}
		if strings.HasSuffix(e.base, "/") {
			t.Errorf("base %q", e.base)
		}
		if err := e.Shutdown(context.Background()); err != nil {
			t.Error(err)
		}
	}
	if _, err := New(Config{URL: "https://collector", Service: Service{Name: "app"}}); err == nil {
		t.Error("a Config without the command's client")
	}
}

// TASK-497 #1, gated (just otlp-collector-test): OpenTelemetry's collector receives every signal: a span, a log
// record with its eventName, and a counter, written by the collector to otlp.json in the directory the test reads.
func TestTASK497TheCollectorReceivesEverySignal(t *testing.T) {
	url, output := os.Getenv("OTLP_TEST_COLLECTOR_URL"), os.Getenv("OTLP_TEST_COLLECTOR_OUTPUT")
	if url == "" || output == "" {
		t.Skip("OTLP_TEST_COLLECTOR_URL and OTLP_TEST_COLLECTOR_OUTPUT not set: just otlp-collector-test")
	}
	run := strings.ReplaceAll(time.Now().Format("150405.000000"), ".", "")
	e, err := New(Config{
		URL: url, HTTPClient: &http.Client{Transport: &http.Transport{}}, Service: Service{Name: "otlp-test-" + run},
		Interval: time.Hour, Logger: slog.New(slog.NewTextHandler(os.Stderr, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, span := e.Start(context.Background(), "span-"+run, SpanServer)
	slog.New(e.Handler(slog.NewJSONHandler(io.Discard, nil))).WarnContext(ctx, "refused", Event("event-"+run))
	span.End()
	e.Counter("counter_"+run, "{request}", "").Add(ctx, 1)
	if err := e.Shutdown(context.Background()); err != nil {
		t.Fatal(err)
	}
	if stats := e.Stats(); stats != (Stats{}) {
		t.Fatalf("not delivered: %+v", stats)
	}
	want := []string{`"span-` + run + `"`, `"eventName":"event-` + run + `"`, `"counter_` + run + `"`}
	deadline := time.Now().Add(15 * time.Second)
	for {
		written, _ := fs.ReadFile(os.DirFS(output), "otlp.json")
		missing := slices.DeleteFunc(slices.Clone(want), func(w string) bool { return bytes.Contains(written, []byte(w)) })
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the collector wrote no %v", missing)
		}
		time.Sleep(200 * time.Millisecond)
	}
}
