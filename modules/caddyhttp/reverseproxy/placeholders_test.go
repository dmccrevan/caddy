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
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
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
			"http.reverse_proxy.placeholders",
		} {
			if val, ok := repl.Get(missing); ok {
				t.Errorf("repl.Get(%q) = (%#v, true), want (nil, false)", missing, val)
			}
		}
		for _, tc := range []struct{ in, want string }{
			{"{http.reverse_proxy.header.X-Missing}", "{http.reverse_proxy.header.X-Missing}"},
			{"{http.reverse_proxy.placeholders}", "{http.reverse_proxy.placeholders}"},
			{`{http.reverse_proxy.placeholders\}}`, "{http.reverse_proxy.placeholders}}"},
		} {
			if got := repl.ReplaceKnown(tc.in, ""); got != tc.want {
				t.Errorf("ReplaceKnown(%q) = %q, want %q", tc.in, got, tc.want)
			}
		}
		// the internal key must not leak the struct's contents
		if got, _ := repl.GetString(proxyPlaceholdersKey); got != "" {
			t.Errorf("GetString(proxyPlaceholdersKey) = %q, want empty", got)
		}
		assertReplGet(t, repl.WithoutFile(), "http.reverse_proxy.header.X-Multi", "a,b")
	})

	t.Run("header_down delete * and add preserve lazy headers", func(t *testing.T) {
		origHdr := http.Header{
			"X-Secret": {"s3cr3t"},
			"X-Drop":   {"gone"},
			"X-Multi":  append(make([]string, 0, 4), "a", "b"),
		}
		origSnapshot := origHdr.Clone()

		h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001"})
		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			return mockResp(http.StatusOK, "200 OK", origHdr), nil
		})
		h.Headers = &headers.Handler{
			Response: &headers.RespHeaderOps{
				HeaderOps: &headers.HeaderOps{
					Delete: []string{"*"},
					Add:    http.Header{"X-Multi": {"c"}},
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
		if !maps.EqualFunc(origHdr, origSnapshot, slices.Equal) {
			t.Fatalf("upstream res.Header mutated: got %v, want %v", origHdr, origSnapshot)
		}
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Secret", "s3cr3t")
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Drop", "gone")
		assertReplGet(t, repl, "http.reverse_proxy.header.X-Multi", "a,b")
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

	t.Run("placeholders follow replacer across cloned vars", func(t *testing.T) {
		proxy := func(req *http.Request, dial string) {
			h := minimalHandler(0, &Upstream{Host: new(Host), Dial: dial})
			h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
				return mockResp(http.StatusOK, "200 OK", http.Header{}), nil
			})
			if err := h.ServeHTTP(httptest.NewRecorder(), req, nopNext); err != nil {
				t.Fatal(err)
			}
		}
		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		repl := req.Context().Value(caddy.ReplacerCtxKey).(*caddy.Replacer)
		vars := req.Context().Value(caddyhttp.VarsCtxKey).(map[string]any)
		proxy(req, "127.0.0.1:9001")

		// Cloned vars with a fresh replacer (e.g. fan-out plugins) must stay independent.
		newRepl := caddy.NewReplacer()
		ctx := context.WithValue(req.Context(), caddyhttp.VarsCtxKey, maps.Clone(vars))
		proxy(req.WithContext(context.WithValue(ctx, caddy.ReplacerCtxKey, newRepl)), "127.0.0.1:9002")
		assertReplGet(t, newRepl, "http.reverse_proxy.upstream.hostport", "127.0.0.1:9002")
		assertReplGet(t, repl, "http.reverse_proxy.upstream.hostport", "127.0.0.1:9001")
	})

	t.Run("finalizeResponse preserves upstream headers", func(t *testing.T) {
		cases := []struct {
			name   string
			status int
			ops    *headers.Handler
			hdr    http.Header
			want   http.Header
		}{
			{
				name: "no hop headers", status: http.StatusOK,
				hdr: http.Header{"X-Kept": {"a", "b"}}, want: http.Header{"X-Kept": {"a", "b"}},
			},
			{
				name: "hop-by-hop headers", status: http.StatusOK,
				hdr:  http.Header{"X-Kept": {"a"}, "Connection": {"keep-alive, x-hop"}, "Keep-Alive": {"timeout=5"}, "X-Hop": {"b"}, "Alt-Svc": {`h3=":443"`}},
				want: http.Header{"X-Kept": {"a"}},
			},
			{
				name: "header_down can set hop-by-hop headers", status: http.StatusOK,
				ops:  &headers.Handler{Response: &headers.RespHeaderOps{HeaderOps: &headers.HeaderOps{Set: http.Header{"Connection": {"close"}}}}},
				hdr:  http.Header{"X-Kept": {"a"}, "Connection": {"keep-alive, x-hop"}, "X-Hop": {"b"}},
				want: http.Header{"X-Kept": {"a"}, "Connection": {"close"}},
			},
			{
				name: "101 switching protocols", status: http.StatusSwitchingProtocols,
				hdr:  http.Header{"X-Kept": {"a"}, "Upgrade": {"websocket"}, "Connection": {"upgrade, x-hop"}, "X-Hop": {"b"}},
				want: http.Header{"X-Kept": {"a"}, "Upgrade": {"websocket"}, "Connection": {"Upgrade"}},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:9001"})
				h.Headers = tc.ops
				orig := tc.hdr.Clone()
				h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
					res := mockResp(tc.status, "", tc.hdr)
					res.Body = fakeRWC{strings.NewReader("ok")}
					return res, nil
				})
				req := httptest.NewRequest(http.MethodGet, "http://example.com/", nil)
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
				rec := httptest.NewRecorder()
				if err := h.ServeHTTP(rec, prepareTestRequest(req), nopNext); err != nil {
					t.Fatal(err)
				}
				if !maps.EqualFunc(tc.hdr, orig, slices.Equal) {
					t.Errorf("upstream headers mutated: got %v, want %v", tc.hdr, orig)
				}
				got := rec.Header()
				got.Del("Via")
				if !maps.EqualFunc(got, tc.want, slices.Equal) {
					t.Errorf("client headers = %v, want %v", got, tc.want)
				}
			})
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

func TestProxyPlaceholdersConcurrent(t *testing.T) {
	repl := caddy.NewReplacer()
	placeholdersFor(repl) // registered before anything else uses repl
	di := DialInfo{Network: "tcp", Address: "127.0.0.1:8080", Host: "127.0.0.1", Port: "8080"}
	r1 := mockResp(http.StatusOK, "200 OK", http.Header{"X-A": {"1", "2"}})
	r2 := mockResp(http.StatusServiceUnavailable, "503 Service Unavailable", http.Header{"X-B": {"3"}})

	var wg sync.WaitGroup
	wg.Go(func() {
		for i := range 200 {
			p := placeholdersFor(repl)
			p.setUpstream(di, i, 100, i%3)
			p.setUpstreamLatency(time.Duration(i) * time.Millisecond)
			if i%2 == 0 {
				p.setResponse(r1)
			} else {
				p.setResponse(r2)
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
		proxyPlaceholdersKey,
	}
	for range 4 {
		wg.Go(func() {
			for range 200 {
				for _, k := range keys {
					_, _ = repl.GetString(k)
				}
			}
		})
	}
	wg.Wait()
}
