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
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type kind int

const (
	kindCounter kind = iota
	kindGauge
	kindHistogram
)

// DefaultBounds are a histogram's bucket bounds in seconds when it is made without its own: from a millisecond to
// ten seconds, for durations.
var DefaultBounds = []float64{0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// overflow is the attribute set every value past an instrument's MaxSeries counts in.
var overflow = []keyValue{{Key: "otel.metric.overflow", Value: anyValue{BoolValue: new(true)}}}

type instrument struct {
	name, unit, description string
	kind                    kind
	bounds                  []float64
	maxSeries               int

	mu     sync.Mutex
	series map[string]*series
	order  []string
}

type series struct {
	attrs   []keyValue
	count   int64 // a counter's sum, a histogram's count
	value   float64
	sum     float64
	buckets []int64
}

// point finds or makes the series of attrs, the overflow series once there are maxSeries. Called with mu held.
func (in *instrument) point(attrs []slog.Attr) *series {
	converted := attributes("", attrs, nil)
	slices.SortFunc(converted, func(a, b keyValue) int { return strings.Compare(a.Key, b.Key) })
	key := seriesKey(converted)
	if s, ok := in.series[key]; ok {
		return s
	}
	if len(in.series) >= in.maxSeries {
		converted, key = overflow, "\x00overflow"
		if s, ok := in.series[key]; ok {
			return s
		}
	}
	s := &series{attrs: converted}
	if in.kind == kindHistogram {
		s.buckets = make([]int64, len(in.bounds)+1)
	}
	in.series[key] = s
	in.order = append(in.order, key)
	return s
}

func seriesKey(attrs []keyValue) string {
	var b strings.Builder
	for _, kv := range attrs {
		b.WriteString(kv.Key)
		b.WriteByte(0)
		switch v := kv.Value; {
		case v.StringValue != nil:
			b.WriteString("s" + *v.StringValue)
		case v.IntValue != nil:
			b.WriteString("i" + *v.IntValue)
		case v.DoubleValue != nil:
			b.WriteString("d" + strconv.FormatFloat(*v.DoubleValue, 'g', -1, 64))
		case v.BoolValue != nil:
			b.WriteString("b" + strconv.FormatBool(*v.BoolValue))
		}
		b.WriteByte(0)
	}
	return b.String()
}

// Counter is a monotonic sum. A nil Counter does nothing.
type Counter struct{ in *instrument }

// Add adds n, which must not be negative, to the series of attrs.
func (c *Counter) Add(_ context.Context, n int64, attrs ...slog.Attr) {
	if c == nil || c.in == nil || n < 0 {
		return
	}
	c.in.mu.Lock()
	defer c.in.mu.Unlock()
	c.in.point(attrs).count += n
}

// Gauge is a value that goes up and down; the last one recorded is exported. A nil Gauge does nothing.
type Gauge struct{ in *instrument }

// Record sets the series of attrs to v.
func (g *Gauge) Record(_ context.Context, v float64, attrs ...slog.Attr) {
	if g == nil || g.in == nil || math.IsNaN(v) {
		return
	}
	g.in.mu.Lock()
	defer g.in.mu.Unlock()
	g.in.point(attrs).value = v
}

// Histogram counts values into buckets. A nil Histogram does nothing.
type Histogram struct{ in *instrument }

// Record counts v in the series of attrs.
func (h *Histogram) Record(_ context.Context, v float64, attrs ...slog.Attr) {
	if h == nil || h.in == nil || math.IsNaN(v) || math.IsInf(v, 0) {
		return
	}
	h.in.mu.Lock()
	defer h.in.mu.Unlock()
	s := h.in.point(attrs)
	s.count++
	s.sum += v
	s.buckets[bucket(h.in.bounds, v)]++
}

// bucket is the bucket of v: the first bound v does not exceed, or the last bucket.
func bucket(bounds []float64, v float64) int {
	for i, bound := range bounds {
		if v <= bound {
			return i
		}
	}
	return len(bounds)
}

// Counter is the counter name; one name is one instrument, and asking for it again returns it. A name already
// used by another kind of instrument gets a Counter that records nothing, and the exporter's logger says so.
func (e *Exporter) Counter(name, unit, description string) *Counter {
	if e == nil {
		return nil
	}
	return &Counter{e.instrument(name, unit, description, kindCounter, nil)}
}

// Gauge is the gauge name, as [Exporter.Counter] is a counter.
func (e *Exporter) Gauge(name, unit, description string) *Gauge {
	if e == nil {
		return nil
	}
	return &Gauge{e.instrument(name, unit, description, kindGauge, nil)}
}

// Histogram is the histogram name with bounds, ascending, or [DefaultBounds] without them, as [Exporter.Counter]
// is a counter. Bounds that do not ascend get a Histogram that records nothing.
func (e *Exporter) Histogram(name, unit, description string, bounds ...float64) *Histogram {
	if e == nil {
		return nil
	}
	if len(bounds) == 0 {
		bounds = DefaultBounds
	}
	for i := 1; i < len(bounds); i++ {
		if !(bounds[i] > bounds[i-1]) {
			e.cfg.Logger.Warn("otlp: histogram bounds do not ascend, the histogram records nothing", "name", name)
			return &Histogram{}
		}
	}
	return &Histogram{e.instrument(name, unit, description, kindHistogram, slices.Clone(bounds))}
}

func (e *Exporter) instrument(name, unit, description string, k kind, bounds []float64) *instrument {
	e.metricsMu.Lock()
	defer e.metricsMu.Unlock()
	for _, in := range e.instruments {
		if in.name == name {
			if in.kind == k {
				return in
			}
			e.cfg.Logger.Warn("otlp: an instrument of this name is of another kind, the new one records nothing", "name", name)
			return nil
		}
	}
	in := &instrument{
		name: name, unit: unit, description: description, kind: k, bounds: bounds,
		maxSeries: e.cfg.MaxSeries, series: map[string]*series{},
	}
	e.instruments = append(e.instruments, in)
	return in
}

// snapshot is every instrument's series at now, and the exporter's own counts.
func (e *Exporter) snapshot(now time.Time) []metric {
	start, at := nanos(e.started), nanos(now)
	e.metricsMu.Lock()
	instruments := slices.Clone(e.instruments)
	e.metricsMu.Unlock()
	metrics := make([]metric, 0, len(instruments)+2)
	for _, in := range instruments {
		m := metric{Name: in.name, Unit: in.unit, Description: in.description}
		in.mu.Lock()
		switch in.kind {
		case kindCounter:
			m.Sum = &sumData{AggregationTemporality: cumulative, IsMonotonic: true}
			for _, key := range in.order {
				s := in.series[key]
				n := strconv.FormatInt(s.count, 10)
				m.Sum.DataPoints = append(m.Sum.DataPoints, numberPoint{Attributes: s.attrs, StartTimeUnixNano: start, TimeUnixNano: at, AsInt: &n})
			}
		case kindGauge:
			m.Gauge = &gaugeData{}
			for _, key := range in.order {
				v := in.series[key].value
				m.Gauge.DataPoints = append(m.Gauge.DataPoints, numberPoint{Attributes: in.series[key].attrs, TimeUnixNano: at, AsDouble: &v})
			}
		case kindHistogram:
			m.Histogram = &histData{AggregationTemporality: cumulative}
			for _, key := range in.order {
				s := in.series[key]
				counts := make([]string, len(s.buckets))
				for i, c := range s.buckets {
					counts[i] = strconv.FormatInt(c, 10)
				}
				m.Histogram.DataPoints = append(m.Histogram.DataPoints, histPoint{
					Attributes: s.attrs, StartTimeUnixNano: start, TimeUnixNano: at,
					Count: strconv.FormatInt(s.count, 10), Sum: s.sum, BucketCounts: counts, ExplicitBounds: in.bounds,
				})
			}
		}
		in.mu.Unlock()
		if len(in.order) > 0 {
			metrics = append(metrics, m)
		}
	}
	stats := e.Stats()
	own := func(name string, values map[string]uint64) metric {
		m := metric{Name: name, Unit: "{record}", Sum: &sumData{AggregationTemporality: cumulative, IsMonotonic: true}}
		for _, signal := range []string{"spans", "logs", "metrics"} {
			if v, ok := values[signal]; ok {
				n := strconv.FormatUint(v, 10)
				m.Sum.DataPoints = append(m.Sum.DataPoints, numberPoint{
					Attributes: []keyValue{{Key: "signal", Value: stringValue(signal)}}, StartTimeUnixNano: start, TimeUnixNano: at, AsInt: &n,
				})
			}
		}
		return m
	}
	return append(metrics,
		own("otlp.exporter.dropped", map[string]uint64{"spans": stats.DroppedSpans, "logs": stats.DroppedLogs}),
		own("otlp.exporter.failed", map[string]uint64{"spans": stats.FailedSpans, "logs": stats.FailedLogs, "metrics": stats.FailedMetrics}))
}
