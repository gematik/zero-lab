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

package ti

import (
	"context"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const probeReportJSON = `{"schema":1,"environment":"dev","duration_ms":3083,
	"counts":{"ok":4,"warn":1,"fail":1},
	"access_paths":[{"access":"ti-vpn","available":false,"probes":1},{"access":"internet","available":true,"probes":5}],
	"probes":[
		{"name":"idpd-ti","access":"ti-vpn","kind":"oidc","url":"https://idp.example/","host":"idp.example","source":"builtin","status":"fail","answered":false,"detail":"timeout","http_status":null,"duration_ms":3000},
		{"name":"fhir-directory","access":"internet","kind":"directory","url":"https://vzd.example/","host":"vzd.example","source":"builtin","status":"ok","answered":true,"detail":"200","http_status":200,"duration_ms":30},
		{"name":"idpd-internet","access":"internet","kind":"oidc","url":"https://idp-i.example/","host":"idp-i.example","source":"builtin","status":"ok","answered":true,"detail":"200","http_status":200,"duration_ms":35},
		{"name":"popp","access":"internet","kind":"zeta","url":"https://popp.example/","host":"popp.example","source":"builtin","status":"ok","answered":true,"detail":"200","http_status":200,"duration_ms":38},
		{"name":"catalog","access":"internet","kind":"catalog","url":"https://cat.example/","host":"cat.example","source":"builtin","status":"warn","answered":true,"detail":"200","http_status":200,"duration_ms":40},
		{"name":"vsdm-1","access":"internet","kind":"zeta","url":"https://vsdm.example/","host":"vsdm.example","source":"catalog","status":"ok","answered":true,"detail":"200","http_status":200,"duration_ms":41}
	]}`

// runnerFunc lets a test decide what each run answers.
type runnerFunc func(ctx context.Context, args ...string) ([]byte, error)

func (f runnerFunc) Run(ctx context.Context, _ []byte, args ...string) ([]byte, error) {
	return f(ctx, args...)
}

func TestProbeWithFailingServicesStillReturnsItsReport(t *testing.T) {
	var asked []string
	runner := runnerFunc(func(_ context.Context, args ...string) ([]byte, error) {
		asked = args
		return nil, &Error{ExitCode: 1, Stdout: []byte(probeReportJSON)}
	})

	report, err := Probe(context.Background(), runner, "dev")
	if err != nil {
		t.Fatalf("exit 1 with a report is a result: %v", err)
	}
	if len(asked) != 2 || asked[0] != "probe" || asked[1] != "dev" {
		t.Errorf("ran %v, want probe dev", asked)
	}
	if report.Environment != "dev" || report.Counts != (ProbeCounts{OK: 2, Fail: 1}) {
		t.Errorf("report %+v", report)
	}
	want := []ProbeAccess{{Access: "ti-vpn", Available: false, Probes: 1}, {Access: "internet", Available: true, Probes: 2}}
	if !slices.Equal(report.AccessPaths, want) {
		t.Errorf("access paths %+v, want %+v", report.AccessPaths, want)
	}
	var names []string
	for _, p := range report.Probes {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"idpd-ti", "idpd-internet", "popp"}) {
		t.Fatalf("probes %v", names)
	}
	got := report.Probes[0]
	if got.Name != "idpd-ti" || got.Access != "ti-vpn" || got.Status != "fail" || got.Detail != "timeout" {
		t.Errorf("probe %+v", got)
	}
}

// An ePA client needs every TI 1.0 service over the VPN, and on the internet only the
// IDP-Dienst and PoPP; TI 2.0's services are not shown, and a VPN path stays even when the
// tool listed nothing else.
func TestProbeShowsWhatAnEPAClientNeeds(t *testing.T) {
	for _, tc := range []struct {
		probe ProbedTarget
		want  bool
	}{
		{ProbedTarget{Name: "epa-1", Access: "ti-vpn"}, true},
		{ProbedTarget{Name: "erx", Access: "ti-vpn"}, true},
		{ProbedTarget{Name: "idpd-ti", Access: "ti-vpn"}, true},
		{ProbedTarget{Name: "idpd-internet", Access: "internet"}, true},
		{ProbedTarget{Name: "popp", Access: "internet"}, true},
		{ProbedTarget{Name: "popp-1", Access: "internet"}, true},
		{ProbedTarget{Name: "poppy", Access: "internet"}, false},
		{ProbedTarget{Name: "fhir-directory", Access: "internet"}, false},
		{ProbedTarget{Name: "catalog", Access: "internet"}, false},
		{ProbedTarget{Name: "vsdm-4", Access: "internet"}, false},
	} {
		if got := needed(tc.probe); got != tc.want {
			t.Errorf("%s over %s: needed %v, want %v", tc.probe.Name, tc.probe.Access, got, tc.want)
		}
	}

	report := ProbeReport{
		AccessPaths: []ProbeAccess{{Access: "ti-vpn"}, {Access: "internet", Available: true, Probes: 1}},
		Probes:      []ProbedTarget{{Name: "catalog", Access: "internet", Status: "ok"}},
	}
	report.focus()
	if want := []ProbeAccess{{Access: "ti-vpn"}}; !slices.Equal(report.AccessPaths, want) {
		t.Errorf("access paths %+v, want %+v", report.AccessPaths, want)
	}
}

func TestProbeFailureWithoutReportIsAnError(t *testing.T) {
	want := &Error{ExitCode: 2, Kind: "environment_invalid", Message: "no such environment"}
	runner := runnerFunc(func(context.Context, ...string) ([]byte, error) { return nil, want })

	_, err := Probe(context.Background(), runner, "dev")
	var got *Error
	if !errors.As(err, &got) || got != want {
		t.Fatalf("err = %v, want the tool's error", err)
	}
}

func TestProbeRefusesAReportOfAnotherSchemaVersion(t *testing.T) {
	other := []byte(`{"schema":2,"environment":"dev"}`)
	for name, runner := range map[string]Runner{
		"exit 0": runnerFunc(func(context.Context, ...string) ([]byte, error) { return other, nil }),
		"exit 1": runnerFunc(func(context.Context, ...string) ([]byte, error) {
			return nil, &Error{ExitCode: 1, Stdout: other}
		}),
	} {
		t.Run(name, func(t *testing.T) {
			if report, err := Probe(context.Background(), runner, "dev"); err == nil {
				t.Fatalf("accepted %+v", report)
			}
		})
	}
}

func TestProberCallersShareOneRunPerEnvironment(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		runner := runnerFunc(func(context.Context, ...string) ([]byte, error) {
			runs.Add(1)
			time.Sleep(3 * time.Second)
			return []byte(probeReportJSON), nil
		})
		prober := NewProber(runner, time.Now)

		var wg sync.WaitGroup
		for range 10 {
			wg.Go(func() {
				if _, err := prober.Probe(t.Context(), "dev"); err != nil {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if got := runs.Load(); got != 1 {
			t.Errorf("%d runs for one environment, want 1", got)
		}

		if _, err := prober.Probe(t.Context(), "ref"); err != nil {
			t.Fatal(err)
		}
		if got := runs.Load(); got != 2 {
			t.Errorf("%d runs after a second environment, want 2", got)
		}
	})
}

func TestProberReusesAResultForAMinuteThenRunsAgain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		runner := runnerFunc(func(context.Context, ...string) ([]byte, error) {
			runs.Add(1)
			return []byte(probeReportJSON), nil
		})
		prober := NewProber(runner, time.Now)

		probe := func() {
			t.Helper()
			if _, err := prober.Probe(t.Context(), "dev"); err != nil {
				t.Fatal(err)
			}
		}
		probe()
		time.Sleep(time.Minute - time.Second)
		probe()
		if got := runs.Load(); got != 1 {
			t.Errorf("%d runs within the minute, want 1", got)
		}
		time.Sleep(time.Second)
		probe()
		if got := runs.Load(); got != 2 {
			t.Errorf("%d runs after the minute, want 2", got)
		}
	})
}

func TestProberReusesAFailedRunToo(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var runs atomic.Int32
		runner := runnerFunc(func(context.Context, ...string) ([]byte, error) {
			runs.Add(1)
			return nil, errors.New("ti is gone")
		})
		prober := NewProber(runner, time.Now)

		for range 3 {
			if _, err := prober.Probe(t.Context(), "dev"); err == nil {
				t.Fatal("want the run's error")
			}
		}
		if got := runs.Load(); got != 1 {
			t.Errorf("%d runs, a failing tool must not be restarted per page load", got)
		}
	})
}

func TestProberRunOutlivesTheCallerThatStartedIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		runner := runnerFunc(func(ctx context.Context, _ ...string) ([]byte, error) {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(3 * time.Second):
				return []byte(probeReportJSON), nil
			}
		})
		prober := NewProber(runner, time.Now)

		leaving, leave := context.WithCancel(t.Context())
		first := make(chan error, 1)
		go func() {
			_, err := prober.Probe(leaving, "dev")
			first <- err
		}()
		synctest.Wait()
		leave()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatalf("leaving caller: %v", err)
		}

		if _, err := prober.Probe(t.Context(), "dev"); err != nil {
			t.Fatalf("second caller shares the run and must get its result: %v", err)
		}
	})
}
