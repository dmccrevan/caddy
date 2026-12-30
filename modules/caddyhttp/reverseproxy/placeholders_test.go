// Copyright 2015 Matthew Holt and The Caddy Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package reverseproxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
)

var nopNext = caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })

func mockResp(status int, statusText string, hdr http.Header) *http.Response {
	return &http.Response{
		StatusCode: status, Status: statusText, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
		Header: hdr, Body: io.NopCloser(strings.NewReader("ok")),
	}
}

func assertReplGet(t *testing.T, repl *caddy.Replacer, key string, want any) {
	t.Helper()
	if got, ok := repl.Get(key); !ok || got != want {
		t.Errorf("repl.Get(%q) = (%#v, %t), want (%#v, true)", key, got, ok, want)
	}
}

func TestProxyPlaceholders(t *testing.T) {
	t.Run("basic types, headers, missing keys, and WithoutFile", func(t *testing.T) {
		h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001", MaxRequests: 42})
		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return mockResp(http.StatusCreated, "201 Created", http.Header{
				"X-Multi":      {"a", "b"},
				"Connection":   {"Keep-Alive, X-Hop"},
				"Keep-Alive":   {"timeout=5"},
				"X-Hop":        {"hop-secret"},
				"X-Empty":      {""},
				"X-Nil":        nil,
				"X-EmptySlice": {},
			}), nil
		})

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		noFileBefore := repl.WithoutFile()
		rec := httptest.NewRecorder()

		if err := h.ServeHTTP(rec, req, nopNext); err != nil {
			t.Fatalf("ServeHTTP: %v", err)
		}
		if got := rec.Header().Get("X-Hop"); got != "" {
			t.Fatalf("client received hop-by-hop X-Hop=%q", got)
		}

		for key, want := range map[string]any{
			"http.reverse_proxy.upstream.address":      "tcp/127.0.0.1:9001",
			"http.reverse_proxy.upstream.hostport":     "127.0.0.1:9001",
			"http.reverse_proxy.upstream.host":         "127.0.0.1",
			"http.reverse_proxy.upstream.port":         "9001",
			"http.reverse_proxy.upstream.requests":     0,
			"http.reverse_proxy.upstream.max_requests": 42,
			"http.reverse_proxy.upstream.fails":        0,
			"http.reverse_proxy.status_code":           http.StatusCreated,
			"http.reverse_proxy.status_text":           "201 Created",
			"http.reverse_proxy.retries":               0,
			"http.reverse_proxy.header.X-Multi":        "a,b",
			"http.reverse_proxy.header.X-Hop":          "hop-secret",
			"http.reverse_proxy.header.Keep-Alive":     "timeout=5",
			"http.reverse_proxy.header.X-Empty":        "",
			"http.reverse_proxy.header.X-Nil":          "",
			"http.reverse_proxy.header.X-EmptySlice":   "",
		} {
			assertReplGet(t, repl, key, want)
		}

		for _, pair := range [][2]string{
			{"http.reverse_proxy.upstream.latency", "http.reverse_proxy.upstream.latency_ms"},
			{"http.reverse_proxy.upstream.duration", "http.reverse_proxy.upstream.duration_ms"},
			{"http.reverse_proxy.duration", "http.reverse_proxy.duration_ms"},
		} {
			dVal, ok := repl.Get(pair[0])
			dur, isDur := dVal.(time.Duration)
			mVal, mok := repl.Get(pair[1])
			ms, isFloat := mVal.(float64)
			if !ok || !isDur || dur < 0 || !mok || !isFloat || ms != dur.Seconds()*1e3 {
				t.Errorf("duration pair (%s=%#v, %s=%#v) invalid", pair[0], dVal, pair[1], mVal)
			}
		}

		for _, missing := range []string{
			"http.reverse_proxy.header.X-Missing",
			"http.reverse_proxy.header.x-multi", // exact canonical key match
			"http.reverse_proxy.status_codes",
		} {
			if val, ok := repl.Get(missing); ok {
				t.Errorf("repl.Get(%q) = (%#v, true), want (nil, false)", missing, val)
			}
		}
		if got := repl.ReplaceKnown("{http.reverse_proxy.header.X-Missing}", ""); got != "{http.reverse_proxy.header.X-Missing}" {
			t.Errorf("ReplaceKnown missing header = %q", got)
		}
		for _, view := range []*caddy.Replacer{noFileBefore, repl.WithoutFile()} {
			assertReplGet(t, view, "http.reverse_proxy.header.X-Multi", "a,b")
			assertReplGet(t, view, "http.reverse_proxy.status_code", http.StatusCreated)
		}
	})

	t.Run("header_down delete * preserves lazy headers", func(t *testing.T) {
		h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001"})
		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return mockResp(http.StatusOK, "200 OK", http.Header{"X-Secret": {"s3cr3t"}, "X-Drop": {"gone"}}), nil
		})
		h.Headers = &headers.Handler{
			Response: &headers.RespHeaderOps{
				HeaderOps: &headers.HeaderOps{
					Delete: []string{"*"},
					Set:    http.Header{"X-Copied": {"{http.reverse_proxy.header.X-Secret}"}},
				},
			},
		}

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, nopNext); err != nil {
			t.Fatalf("ServeHTTP: %v", err)
		}
		if rec.Header().Get("X-Copied") != "s3cr3t" || rec.Header().Get("X-Drop") != "" {
			t.Fatalf("client headers = %v", rec.Header())
		}
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Secret", "s3cr3t")
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Drop", "gone")
	})

	t.Run("retry clears stale headers", func(t *testing.T) {
		var attempts atomic.Int32
		h := minimalHandlerWithRetryMatch(1, caddyhttp.MatcherSets{
			{newExpressionMatcher(t, `{http.reverse_proxy.header.X-Retry} == "true"`)},
		}, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001"})
		h.LoadBalancing.SelectionPolicy = FirstSelection{}
		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			if attempts.Add(1) == 1 {
				return mockResp(http.StatusServiceUnavailable, "503 Service Unavailable",
					http.Header{"X-Retry": {"true"}, "X-First": {"stale"}}), nil
			}
			return mockResp(http.StatusOK, "200 OK", http.Header{"X-Second": {"fresh"}}), nil
		})

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		if err := h.ServeHTTP(httptest.NewRecorder(), req, nopNext); err != nil {
			t.Fatalf("ServeHTTP: %v", err)
		}
		assertReplGet(t, repl, "http.reverse_proxy.retries", 1)
		assertReplGet(t, repl, "http.reverse_proxy.status_code", http.StatusOK)
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Second", "fresh")
		for _, stale := range []string{"http.reverse_proxy.header.X-Retry", "http.reverse_proxy.header.X-First"} {
			if val, ok := repl.Get(stale); ok {
				t.Errorf("stale header %q leaked: %#v", stale, val)
			}
		}
	})

	t.Run("chained proxies and copy_response status", func(t *testing.T) {
		caddyCtx, cancel := caddy.NewContext(caddy.Context{Context: context.Background()})
		defer cancel()

		var appSawUser string
		appProxy := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9002"})
		appProxy.Transport = roundTripFunc(func(r *http.Request) (*http.Response, error) {
			appSawUser = r.Header.Get("Remote-User")
			return mockResp(http.StatusNotFound, "404 Not Found", http.Header{"X-App": {"from-app"}}), nil
		})
		appRoutes := caddyhttp.RouteList{{Handlers: []caddyhttp.MiddlewareHandler{CopyResponseHandler{StatusCode: "202"}}}}
		if err := appRoutes.Provision(caddyCtx); err != nil {
			t.Fatal(err)
		}
		appProxy.HandleResponse = []caddyhttp.ResponseHandler{{Routes: appRoutes}}

		authProxy := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001"})
		authProxy.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return mockResp(http.StatusOK, "200 OK", http.Header{"Remote-User": {"alice"}, "X-Auth": {"from-auth"}}), nil
		})
		authRoutes := caddyhttp.RouteList{{Handlers: []caddyhttp.MiddlewareHandler{copyAuthUserMiddleware{}}}}
		if err := authRoutes.Provision(caddyCtx); err != nil {
			t.Fatal(err)
		}
		authProxy.HandleResponse = []caddyhttp.ResponseHandler{{Routes: authRoutes}}

		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		rec := httptest.NewRecorder()
		next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			return appProxy.ServeHTTP(w, r, nopNext)
		})
		if err := authProxy.ServeHTTP(rec, req, next); err != nil {
			t.Fatalf("ServeHTTP: %v", err)
		}
		if appSawUser != "alice" || rec.Code != http.StatusAccepted {
			t.Fatalf("appSawUser=%q status=%d, want alice / 202", appSawUser, rec.Code)
		}
		assertReplGet(t, repl, "http.reverse_proxy.status_code", http.StatusNotFound)
		assertReplGet(t, repl, "http.reverse_proxy.upstream.hostport", "127.0.0.1:9002")
		assertReplGet(t, repl, "http.reverse_proxy.header.X-App", "from-app")
		if val, ok := repl.Get("http.reverse_proxy.header.X-Auth"); ok {
			t.Errorf("proxy 1 header X-Auth leaked after proxy 2: %#v", val)
		}
	})
}

type copyAuthUserMiddleware struct{}

func (copyAuthUserMiddleware) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	repl := r.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
	if val, ok := repl.GetString("http.reverse_proxy.header.Remote-User"); ok {
		r.Header.Set("Remote-User", val)
	}
	return next.ServeHTTP(w, r)
}

func TestProxyPlaceholdersZeroAllocsAndConcurrent(t *testing.T) {
	repl := caddy.NewReplacer()
	pv := proxyVarsFor(repl)
	di := DialInfo{Network: "tcp", Address: "127.0.0.1:8080", Host: "127.0.0.1", Port: "8080"}
	ih1 := immutableHeader{h: http.Header{"X-A": {"1", "2"}}}
	ih2 := immutableHeader{h: http.Header{"X-B": {"3"}}}

	if allocs := testing.AllocsPerRun(100, func() { _ = proxyVarsFor(repl) }); allocs != 0 {
		t.Errorf("proxyVarsFor hit allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { pv.setUpstream(di, 1, 10, 0) }); allocs != 0 {
		t.Errorf("setUpstream allocs = %v, want 0", allocs)
	}
	if allocs := testing.AllocsPerRun(100, func() { pv.setResponse(ih1, http.StatusOK, "200 OK") }); allocs != 0 {
		t.Errorf("setResponse allocs = %v, want 0", allocs)
	}

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			p := proxyVarsFor(repl)
			p.setUpstream(di, i, 100, i%3)
			p.setUpstreamLatency(time.Duration(i) * time.Millisecond)
			if i%2 == 0 {
				p.setResponse(ih1, http.StatusOK, "200 OK")
			} else {
				p.setResponse(ih2, http.StatusServiceUnavailable, "503 Service Unavailable")
			}
			p.setUpstreamDuration(time.Duration(i) * time.Millisecond)
			p.setRetries(i % 2)
			p.setDuration(time.Duration(i) * time.Millisecond)
		}
	})
	keys := []string{
		"http.reverse_proxy.upstream.address", "http.reverse_proxy.upstream.hostport",
		"http.reverse_proxy.upstream.requests", "http.reverse_proxy.upstream.latency_ms",
		"http.reverse_proxy.header.X-A", "http.reverse_proxy.header.X-B",
		"http.reverse_proxy.status_code", "http.reverse_proxy.upstream.duration",
		"http.reverse_proxy.duration", "http.reverse_proxy.retries",
	}
	for range 4 {
		wg.Go(func() {
			for range 200 {
				for _, k := range keys {
					_, _ = repl.Get(k)
				}
			}
		})
	}
	wg.Wait()
}
