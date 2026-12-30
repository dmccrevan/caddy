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
	"net/http"
	"net/textproto"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

// immutableHeader is a read-only view over an upstream http.Header map.
// Ownership is transferred via detachResponseHeader, which clears res.Header
// so downstream code cannot mutate the original upstream headers in place.
type immutableHeader struct {
	h http.Header
}

// detachResponseHeader transfers ownership of res.Header into an immutableHeader
// and nils res.Header so no subsequent code holding res can mutate the map.
func detachResponseHeader(res *http.Response) immutableHeader {
	ih := immutableHeader{h: res.Header}
	res.Header = nil
	return ih
}

func (ih immutableHeader) get(key string) string {
	return ih.h.Get(key)
}

func (ih immutableHeader) getJoined(field string) (string, bool) {
	vals, ok := ih.h[field]
	if !ok {
		return "", false
	}
	return strings.Join(vals, ","), true
}

func (ih immutableHeader) strippedClone() http.Header {
	hdr := ih.h.Clone()
	if hdr == nil {
		hdr = make(http.Header)
	}
	stripHopByHopHeaders(hdr)
	return hdr
}

func (ih immutableHeader) copyNonHopTo(dst http.Header) {
	copyNonHopHeaders(dst, ih.h)
}

func (ih immutableHeader) isIncremental() bool {
	return caddyhttp.IsIncremental(ih.h)
}

func (ih immutableHeader) match(m *caddyhttp.ResponseMatcher, statusCode int) bool {
	return m.Match(statusCode, ih.h)
}

func (ih immutableHeader) isConnectionNominated(canonicalKey string) bool {
	return isConnectionHeader(ih.h["Connection"], canonicalKey)
}

// flushInterval computes the flush interval using hdr when header_down produced a
// stripped/modified copy, or the detached upstream headers otherwise (omitting
// Content-Type if Connection nominated it as hop-by-hop).
func (ih immutableHeader) flushInterval(h *Handler, req *http.Request, res *http.Response, hdr http.Header, responseWasIncremental bool) time.Duration {
	flushRes := http.Response{
		ContentLength: res.ContentLength,
		Header:        hdr,
	}
	if hdr == nil && !ih.isConnectionNominated("Content-Type") {
		flushRes.Header = ih.h
	}
	return h.flushInterval(req, &flushRes, responseWasIncremental)
}

// copyNonHopHeaders copies all headers from src to dst except hop-by-hop
// headers (both static hopHeaders and fields nominated by the Connection
// header), without mutating src.
func copyNonHopHeaders(dst, src http.Header) {
	connHeaders := src["Connection"]
	var singleConnToken string
	var connSet map[string]struct{}
	switch {
	case len(connHeaders) == 0:
		// Fast path: no Connection header, skip nominated-header checks.
	case len(connHeaders) == 1 && !strings.ContainsRune(connHeaders[0], ','):
		// Common HTTP/1.1 path (e.g. "Connection: keep-alive"): trim once outside
		// the loop so filtering stays O(H) with zero allocations.
		singleConnToken = textproto.TrimString(connHeaders[0])
	default:
		// Multi-token or multi-line Connection header: precompute the canonicalized
		// set once so filtering stays O(H + C) rather than O(H * C).
		connSet = make(map[string]struct{})
		for _, f := range connHeaders {
			for sf := range strings.SplitSeq(f, ",") {
				if sf = textproto.TrimString(sf); sf != "" {
					connSet[http.CanonicalHeaderKey(sf)] = struct{}{}
				}
			}
		}
	}

	for k, vv := range src {
		if isHopHeader(k) {
			continue
		}
		if singleConnToken != "" {
			// EqualFold is an alloc-free prefilter before CanonicalHeaderKey.
			if strings.EqualFold(singleConnToken, k) && http.CanonicalHeaderKey(singleConnToken) == k {
				continue
			}
		} else if len(connSet) > 0 {
			if _, ok := connSet[k]; ok {
				continue
			}
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

func isConnectionHeader(connHeaders []string, canonicalKey string) bool {
	for _, f := range connHeaders {
		for sf := range strings.SplitSeq(f, ",") {
			// EqualFold is an alloc-free prefilter before CanonicalHeaderKey.
			if sf = textproto.TrimString(sf); sf != "" && strings.EqualFold(sf, canonicalKey) && http.CanonicalHeaderKey(sf) == canonicalKey {
				return true
			}
		}
	}
	return false
}
