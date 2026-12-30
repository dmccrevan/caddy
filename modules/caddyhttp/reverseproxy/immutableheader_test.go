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
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/headers"
)

// finalizeResponse is a test-only convenience wrapper around finalizeResponseWithHeader
// so existing unit tests constructing *http.Response directly do not need to detach res.Header.
func (h *Handler) finalizeResponse(
	rw http.ResponseWriter,
	req *http.Request,
	res *http.Response,
	repl *caddy.Replacer,
	start time.Time,
	logger *zap.Logger,
	upstreamAddr string,
) error {
	return h.finalizeResponseWithHeader(rw, req, res, immutableHeader{h: res.Header}, repl, start, logger, upstreamAddr)
}

func TestFinalizeResponseDoesNotMutateResHeader(t *testing.T) {
	cases := []struct {
		name            string
		status          int
		responseBuffers int64
		headerOps       *headers.RespHeaderOps
		resHeader       http.Header
		wantErr         error
		wantRW          map[string]string
		wantAbsent      []string
	}{
		{
			name:   "200 strips hop-by-hop and Connection-nominated",
			status: http.StatusOK,
			resHeader: http.Header{
				"Content-Type": {"text/plain"},
				"Connection":   {"Keep-Alive, X-Custom-Hop"},
				"Keep-Alive":   {"timeout=5"},
				"Alt-Svc":      {`h2=":443"`},
				"X-Custom-Hop": {"secret"},
			},
			wantRW:     map[string]string{"Content-Type": "text/plain", "Via": "1.1 Caddy"},
			wantAbsent: []string{"Connection", "Keep-Alive", "Alt-Svc", "X-Custom-Hop"},
		},
		{
			name:   "200 with header_down delete *",
			status: http.StatusOK,
			headerOps: &headers.RespHeaderOps{
				HeaderOps: &headers.HeaderOps{Delete: []string{"*"}, Set: http.Header{"X-New": {"val"}}},
			},
			resHeader:  http.Header{"X-Original": {"keep"}, "Connection": {"close"}},
			wantRW:     map[string]string{"X-New": "val", "Via": "1.1 Caddy"},
			wantAbsent: []string{"X-Original", "Connection"},
		},
		{
			name:   "101 switching protocols",
			status: http.StatusSwitchingProtocols,
			resHeader: http.Header{
				"Upgrade":      {"websocket"},
				"Connection":   {"Upgrade, X-Hop"},
				"X-Hop":        {"strip"},
				"Alt-Svc":      {`h2=":443"`},
				"X-End-To-End": {"keep"},
			},
			wantRW:     map[string]string{"Upgrade": "websocket", "Connection": "Upgrade", "X-End-To-End": "keep"},
			wantAbsent: []string{"X-Hop", "Alt-Svc"},
		},
		{
			name:            "incremental refused without header_down",
			status:          http.StatusOK,
			responseBuffers: 1024,
			wantErr:         errIncrementalRefused,
			resHeader:       http.Header{"Incremental": {"?1"}, "Proxy-Status": {"upstream"}, "Connection": {"Keep-Alive"}},
			wantRW:          map[string]string{"Proxy-Status": "upstream, caddy;error=incremental_refused"},
		},
		{
			name:            "incremental refused with header_down",
			status:          http.StatusOK,
			responseBuffers: 1024,
			wantErr:         errIncrementalRefused,
			headerOps: &headers.RespHeaderOps{
				HeaderOps: &headers.HeaderOps{Set: http.Header{"Incremental": {"?1"}}},
			},
			resHeader: http.Header{"Proxy-Status": {"upstream"}, "X-Original": {"keep"}},
			wantRW:    map[string]string{"Proxy-Status": "upstream, caddy;error=incremental_refused"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := &Handler{logger: caddy.Log(), ResponseBuffers: tc.responseBuffers, ProxyStatusName: "caddy"}
			if tc.headerOps != nil {
				h.Headers = &headers.Handler{Response: tc.headerOps}
			}
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req = req.WithContext(context.WithValue(req.Context(), caddyhttp.VarsCtxKey, map[string]any{}))
			if tc.status == http.StatusSwitchingProtocols {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}

			snapshot := tc.resHeader.Clone()
			res := &http.Response{
				StatusCode: tc.status, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				ContentLength: 2, Header: tc.resHeader, Body: fakeRWC{strings.NewReader("ok")},
			}
			rw := httptest.NewRecorder()
			err := h.finalizeResponse(rw, req, res, caddy.NewReplacer(), time.Now(), caddy.Log(), "")
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			for k, want := range tc.wantRW {
				if got := rw.Header().Get(k); got != want {
					t.Errorf("rw header %q = %q, want %q", k, got, want)
				}
			}
			for _, k := range tc.wantAbsent {
				if got := rw.Header().Get(k); got != "" {
					t.Errorf("rw header %q = %q, want empty", k, got)
				}
			}
			if !maps.EqualFunc(res.Header, snapshot, slices.Equal) {
				t.Fatalf("res.Header mutated:\ngot:  %v\nwant: %v", res.Header, snapshot)
			}
		})
	}

	t.Run("reverseProxy detaches res.Header", func(t *testing.T) {
		var captured *http.Response
		h := minimalHandler(0, &Upstream{Host: new(Host), Dial: "127.0.0.1:80"})
		h.Transport = roundTripFunc(func(*http.Request) (*http.Response, error) {
			captured = &http.Response{
				StatusCode: http.StatusOK, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
				Header: http.Header{"X-Orig": {"kept"}, "Connection": {"X-Hop"}, "X-Hop": {"secret"}},
				Body:   io.NopCloser(strings.NewReader("ok")),
			}
			return captured, nil
		})
		req := prepareTestRequest(httptest.NewRequest(http.MethodGet, "http://example.com/", nil))
		rec := httptest.NewRecorder()
		if err := h.ServeHTTP(rec, req, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil })); err != nil {
			t.Fatalf("ServeHTTP: %v", err)
		}
		if captured == nil || captured.Header != nil {
			t.Fatalf("res.Header was not detached (nil): %v", captured)
		}
		if rec.Header().Get("X-Orig") != "kept" || rec.Header().Get("X-Hop") != "" {
			t.Fatalf("client headers = %v", rec.Header())
		}
	})
}

func TestCopyNonHopHeadersMatchesStripHopByHop(t *testing.T) {
	for _, hop := range hopHeaders {
		if !isHopHeader(hop) {
			t.Errorf("isHopHeader(%q) = false, want true", hop)
		}
	}

	inputs := []http.Header{
		{
			"Content-Type": {"application/json"}, "X-Multi": {"one", "two"},
			"Alt-Svc": {`h3=":443"`}, "Connection": {"keep-alive, X-Custom-ID, x-lower-nom"},
			"Proxy-Connection": {"keep-alive"}, "Keep-Alive": {"timeout=10"},
			"Proxy-Authenticate": {"Basic"}, "Proxy-Authorization": {"Basic abc"},
			"Te": {"trailers"}, "Trailer": {"X-Checksum"}, "Transfer-Encoding": {"chunked"},
			"Upgrade": {"h2c"}, "X-Custom-Id": {"drop"}, "X-Lower-Nom": {"drop"},
			"x-noncanonical": {"preserve"},
		},
		{"Content-Type": {"text/plain"}, "Connection": {"keep-alive", "X-Second"}, "X-Second": {"drop"}, "X-Kept": {"yes"}},
		{"Content-Type": {"text/plain"}, "Connection": {"x-noncanonical"}, "x-noncanonical": {"raw"}, "X-Noncanonical": {"drop"}},
		{"Content-Type": {"text/plain"}, "Connection": {"keep-alive"}, "Keep-Alive": {"timeout=5"}, "X-Ok": {"yes"}},
		{"Content-Type": {"text/html"}},
		nil,
	}

	for i, src := range inputs {
		srcCopy, expected := src.Clone(), make(http.Header)
		if srcCopy != nil {
			stripHopByHopHeaders(srcCopy)
			copyHeader(expected, srcCopy)
		}
		snapshot, got := src.Clone(), make(http.Header)
		copyNonHopHeaders(got, src)
		if !maps.EqualFunc(got, expected, slices.Equal) {
			t.Errorf("case %d: got %v, want %v", i, got, expected)
		}
		if !maps.EqualFunc(src, snapshot, slices.Equal) {
			t.Errorf("case %d: mutated src", i)
		}
	}

	// Large multi-token Connection must stay O(H + C), not O(H * C).
	large := make(http.Header, 501)
	for i := range 500 {
		large[fmt.Sprintf("X-Header-%d", i)] = []string{"val"}
	}
	tokens := make([]string, 5000)
	for i := range tokens {
		tokens[i] = fmt.Sprintf("x-header-%d", i*2)
	}
	large["Connection"] = []string{strings.Join(tokens, ", ")}
	want := make(http.Header, 250)
	largeCopy := large.Clone()
	stripHopByHopHeaders(largeCopy)
	copyHeader(want, largeCopy)
	start := time.Now()
	got := make(http.Header, 250)
	copyNonHopHeaders(got, large)
	if !maps.EqualFunc(got, want, slices.Equal) || time.Since(start) > 2*time.Second {
		t.Fatalf("large Connection copy failed or was non-linear (%v)", time.Since(start))
	}

	// Zero-alloc fast paths (no Connection and single-token Connection).
	src := http.Header{"Content-Type": {"application/json"}, "Keep-Alive": {"timeout=5"}}
	dst := http.Header{"Content-Type": make([]string, 0, 1)}
	for _, conn := range [][]string{nil, {"keep-alive"}} {
		s := src.Clone()
		if conn != nil {
			s["Connection"] = conn
		}
		if allocs := testing.AllocsPerRun(100, func() {
			dst["Content-Type"] = dst["Content-Type"][:0]
			copyNonHopHeaders(dst, s)
		}); allocs != 0 {
			t.Errorf("copyNonHopHeaders(Connection=%v) allocs = %v, want 0", conn, allocs)
		}
	}
}

func TestImmutableHeaderFlushIntervalConnectionContentType(t *testing.T) {
	h := &Handler{FlushInterval: caddy.Duration(10 * time.Second)}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	res := &http.Response{ContentLength: 10}

	sse := immutableHeader{h: http.Header{"Content-Type": {"text/event-stream"}}}
	if got := sse.flushInterval(h, req, res, nil, false); got != -1 {
		t.Fatalf("SSE control flushInterval = %v, want -1", got)
	}

	for _, conn := range []string{"Content-Type", "keep-alive, content-type"} {
		ih := immutableHeader{h: http.Header{"Content-Type": {"text/event-stream"}, "Connection": {conn}}}
		if got := ih.flushInterval(h, req, res, nil, false); got != 10*time.Second {
			t.Errorf("Connection:%q (no header_down) flushInterval = %v, want 10s", conn, got)
		}
		if got := ih.flushInterval(h, req, res, ih.strippedClone(), false); got != 10*time.Second {
			t.Errorf("Connection:%q (header_down) flushInterval = %v, want 10s", conn, got)
		}
	}
}
