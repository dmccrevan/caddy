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
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const proxyPlaceholderPrefix = "http.reverse_proxy."

// proxyVars lazily supplies {http.reverse_proxy.*} placeholders for a request
// without eagerly populating the replacer's static map on every proxy attempt.
type proxyVars struct {
	mu sync.RWMutex

	upstreamNetwork string
	upstreamAddress string
	upstreamHost    string
	upstreamPort    string
	statusText      string

	resHeader immutableHeader

	upstreamRequests    int
	upstreamMaxRequests int
	upstreamFails       int
	statusCode          int
	retries             int

	upstreamLatency  time.Duration
	upstreamDuration time.Duration
	duration         time.Duration

	hasUpstream         bool
	hasUpstreamLatency  bool
	hasResponse         bool
	hasUpstreamDuration bool
	hasDuration         bool
	hasRetries          bool
}

func newProxyVars() *proxyVars {
	return new(proxyVars)
}

func proxyVarsFor(repl *caddy.Replacer) *proxyVars {
	return caddy.GetOrAddProvider(repl, newProxyVars)
}

func (v *proxyVars) setUpstream(di DialInfo, requests, maxRequests, fails int) {
	v.mu.Lock()
	v.upstreamNetwork = di.Network
	v.upstreamAddress = di.Address
	v.upstreamHost = di.Host
	v.upstreamPort = di.Port
	v.upstreamRequests = requests
	v.upstreamMaxRequests = maxRequests
	v.upstreamFails = fails
	v.hasUpstream = true
	v.mu.Unlock()
}

func (v *proxyVars) setUpstreamLatency(d time.Duration) {
	v.mu.Lock()
	v.upstreamLatency = d
	v.hasUpstreamLatency = true
	v.mu.Unlock()
}

func (v *proxyVars) setResponse(hdr immutableHeader, statusCode int, statusText string) {
	v.mu.Lock()
	v.resHeader = hdr
	v.statusCode = statusCode
	v.statusText = statusText
	v.hasResponse = true
	v.mu.Unlock()
}

func (v *proxyVars) setUpstreamDuration(d time.Duration) {
	v.mu.Lock()
	v.upstreamDuration = d
	v.hasUpstreamDuration = true
	v.mu.Unlock()
}

func (v *proxyVars) setRetries(retries int) {
	v.mu.Lock()
	v.retries = retries
	v.hasRetries = true
	v.mu.Unlock()
}

func (v *proxyVars) setDuration(d time.Duration) {
	v.mu.Lock()
	v.duration = d
	v.hasDuration = true
	v.mu.Unlock()
}

func (v *proxyVars) Replace(key string) (any, bool) {
	suffix, ok := strings.CutPrefix(key, proxyPlaceholderPrefix)
	if !ok {
		return nil, false
	}

	v.mu.RLock()
	defer v.mu.RUnlock()

	if field, ok := strings.CutPrefix(suffix, "header."); ok {
		if !v.hasResponse {
			return nil, false
		}
		if val, ok := v.resHeader.getJoined(field); ok {
			return val, true
		}
		return nil, false
	}

	switch suffix {
	case "upstream.address":
		if !v.hasUpstream {
			return nil, false
		}
		return caddy.JoinNetworkAddress(v.upstreamNetwork, v.upstreamHost, v.upstreamPort), true
	case "upstream.hostport":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamAddress, true
	case "upstream.host":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamHost, true
	case "upstream.port":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamPort, true
	case "upstream.requests":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamRequests, true
	case "upstream.max_requests":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamMaxRequests, true
	case "upstream.fails":
		if !v.hasUpstream {
			return nil, false
		}
		return v.upstreamFails, true
	case "upstream.latency":
		if !v.hasUpstreamLatency {
			return nil, false
		}
		return v.upstreamLatency, true
	case "upstream.latency_ms":
		if !v.hasUpstreamLatency {
			return nil, false
		}
		return v.upstreamLatency.Seconds() * 1e3, true // multiply seconds to preserve decimal (see #4666)
	case "upstream.duration":
		if !v.hasUpstreamDuration {
			return nil, false
		}
		return v.upstreamDuration, true
	case "upstream.duration_ms":
		if !v.hasUpstreamDuration {
			return nil, false
		}
		return v.upstreamDuration.Seconds() * 1e3, true
	case "status_code":
		if !v.hasResponse {
			return nil, false
		}
		return v.statusCode, true
	case "status_text":
		if !v.hasResponse {
			return nil, false
		}
		return v.statusText, true
	case "duration":
		if !v.hasDuration {
			return nil, false
		}
		return v.duration, true
	case "duration_ms":
		if !v.hasDuration {
			return nil, false
		}
		return v.duration.Seconds() * 1e3, true // multiply seconds to preserve decimal (see #4666)
	case "retries":
		if !v.hasRetries {
			return nil, false
		}
		return v.retries, true
	}

	return nil, false
}

var _ caddy.ReplacementProvider = (*proxyVars)(nil)
