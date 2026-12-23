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

// Command metsubushi is a featherweight pod smoke-test endpoint: an HTML page with live pod information
// and the reflected request headers, plus a small httpbin-style JSON API. It listens on PORT (default 8080).
package main

import (
	"crypto/rand"
	_ "embed"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

//go:embed index.html
var indexHTML []byte

var (
	startTime = time.Now()
	reqCount  atomic.Int64
)

func main() {
	addr := ":" + envOr("PORT", "8080")
	l, err := limitsFromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(os.Stderr, "configuration:", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           newHandler(l),
		ReadHeaderTimeout: 5 * time.Second,
	}

	fmt.Printf("metsubushi smoke test listening on %s (host=%s)\n", addr, hostname())
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "server error:", err)
		os.Exit(1)
	}
}

func newHandler(l limits) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", handleIndex)
	mux.HandleFunc("/healthz", handleHealth)
	mux.HandleFunc("/api/info", handleInfo)
	mux.HandleFunc("/api/headers", handleHeaders)
	mux.HandleFunc("/api/ip", handleIP)
	mux.HandleFunc("/api/uuid", handleUUID)
	mux.HandleFunc("/api/get", handleEcho)
	mux.HandleFunc("/api/anything", handleEcho)
	mux.HandleFunc("/api/status/", handleStatus)
	mux.HandleFunc("GET /api/bytes/{n}", handleBytes(l))
	mux.HandleFunc("GET /api/stream/{n}", handleStream(l))
	mux.HandleFunc("GET /api/ws", handleWS(l))
	return count(secure(limitBody(l.maxBytes, mux)))
}

// count tallies served requests; secure sets a few sane response headers.
func count(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqCount.Add(1)
		next.ServeHTTP(w, r)
	})
}

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Server", "metsubushi")
		next.ServeHTTP(w, r)
	})
}

func handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	// The same URL serves the smoke test's two readers: a browser gets the page, curl and test programs the
	// request echoed back, as /api/anything does.
	w.Header().Set("Vary", "Accept")
	if !wantsHTML(r.Header.Values("Accept")) {
		writeEcho(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(indexHTML)
}

// wantsHTML reports whether an Accept field names text/html without refusing it (q=0), which is what browsers send
// and curl, with its */*, does not.
func wantsHTML(accept []string) bool {
	for _, line := range accept {
		for item := range strings.SplitSeq(line, ",") {
			mediaType, params, _ := strings.Cut(item, ";")
			if !strings.EqualFold(strings.TrimSpace(mediaType), "text/html") {
				continue
			}
			refused := false
			for param := range strings.SplitSeq(params, ";") {
				name, value, _ := strings.Cut(param, "=")
				if strings.EqualFold(strings.TrimSpace(name), "q") {
					if q, err := strconv.ParseFloat(strings.TrimSpace(value), 64); err == nil && q == 0 {
						refused = true
					}
				}
			}
			if !refused {
				return true
			}
		}
	}
	return false
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "healthy",
		"uptimeSeconds":  int64(time.Since(startTime).Seconds()),
		"requestsServed": reqCount.Load(),
	})
}

func handleInfo(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, info())
}

func info() map[string]any {
	return map[string]any{
		"app":      "metsubushi",
		"status":   "healthy",
		"hostname": hostname(),
		// Prefer the downward-API env vars; fall back to the pod's own context so the page is populated even
		// when the deployment doesn't inject them. (NODE_NAME has no in-pod source — it needs the env var.)
		"podName":        envOr("POD_NAME", hostname()),
		"podNamespace":   envOr("POD_NAMESPACE", k8sNamespace()),
		"podIP":          envOr("POD_IP", firstLocalIP()),
		"nodeName":       os.Getenv("NODE_NAME"),
		"serviceName":    envOr("SERVICE_NAME", "metsubushi"),
		"logoutUrl":      os.Getenv("LOGOUT_URL"),
		"localAddresses": localAddrs(),
		"platform":       runtime.GOOS + "/" + runtime.GOARCH,
		"numCPU":         runtime.NumCPU(),
		"pid":            os.Getpid(),
		"startedAt":      startTime.UTC().Format(time.RFC3339),
		"serverTime":     time.Now().UTC().Format(time.RFC3339),
		"uptimeSeconds":  int64(time.Since(startTime).Seconds()),
		"requestsServed": reqCount.Load(),
	}
}

func handleHeaders(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"headers": flatHeaders(r),
		"host":    r.Host,
		"method":  r.Method,
		"proto":   r.Proto,
		"origin":  clientIP(r),
	})
}

func handleIP(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"origin": clientIP(r)})
}

func handleUUID(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"uuid": uuidV4()})
}

func handleEcho(w http.ResponseWriter, r *http.Request) {
	writeEcho(w, r)
}

// echo is the request as it arrived, which is what a smoke test behind a gateway needs to see: above all the
// headers the gateway added.
func echo(r *http.Request) map[string]any {
	args := map[string]string{}
	for k, v := range r.URL.Query() {
		args[k] = strings.Join(v, ",")
	}
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return map[string]any{
		"app":     "metsubushi",
		"method":  r.Method,
		"url":     scheme + "://" + r.Host + r.URL.RequestURI(),
		"args":    args,
		"headers": flatHeaders(r),
		"origin":  clientIP(r),
		"host":    hostname(),
	}
}

func handleStatus(w http.ResponseWriter, r *http.Request) {
	raw := strings.TrimPrefix(r.URL.Path, "/api/status/")
	code, err := strconv.Atoi(raw)
	if err != nil || code < 100 || code > 599 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "status code must be between 100 and 599"})
		return
	}
	writeJSON(w, code, map[string]any{"status": code, "text": http.StatusText(code)})
}

func flatHeaders(r *http.Request) map[string]string {
	out := make(map[string]string, len(r.Header))
	for k, v := range r.Header {
		out[k] = strings.Join(v, ", ")
	}
	return out
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return ip
	}
	return r.RemoteAddr
}

func localAddrs() []string {
	var out []string
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return out
	}
	for _, a := range addrs {
		if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
			if ip4 := ipnet.IP.To4(); ip4 != nil {
				out = append(out, ip4.String())
			}
		}
	}
	sort.Strings(out)
	return out
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "unknown"
	}
	return h
}

// k8sNamespace reads the namespace from the service-account mount, present in every pod even without the
// downward API; "" outside Kubernetes.
func k8sNamespace() string {
	b, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// firstLocalIP returns the pod's primary non-loopback IPv4 — a fallback for POD_IP.
func firstLocalIP() string {
	if a := localAddrs(); len(a) > 0 {
		return a[0]
	}
	return ""
}

func uuidV4() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// writeJSON answers as encoding/json v1 did: sorted members, null for a nil slice, and invalid
// UTF-8 from the echoed request replaced rather than failing the answer.
func writeJSON(w http.ResponseWriter, code int, v any) {
	body, err := json.Marshal(v,
		json.Deterministic(true),
		json.FormatNilSliceAsNull(true),
		jsontext.AllowInvalidUTF8(true),
		jsontext.WithIndent("  "))
	if err != nil {
		fmt.Fprintln(os.Stderr, "encode response:", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	if _, err := w.Write(append(body, '\n')); err != nil {
		fmt.Fprintln(os.Stderr, "write response:", err)
	}
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
