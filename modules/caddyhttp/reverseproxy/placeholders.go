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
	"strings"
	"sync"
	"time"

	"github.com/caddyserver/caddy/v2"
)

const (
	proxyPlaceholderPrefix = "http.reverse_proxy."

	// proxyPlaceholdersKey stores the request's *proxyPlaceholders in the
	// replacer so chained proxies (e.g. forward_auth -> reverse_proxy) reuse
	// one shared provider. The trailing '}' makes it unaddressable from {...}
	// placeholder syntax in configs and templates.
	proxyPlaceholdersKey = "http.reverse_proxy.placeholders}"
)

// proxyPlaceholders lazily supplies {http.reverse_proxy.*} placeholders for a
// request so proxies that don't reference them avoid eagerly populating the
// replacer's static map on every attempt.
type proxyPlaceholders struct {
	// Connections can be dialed in background goroutines that evaluate placeholders.
	mu sync.RWMutex

	upstreamNetwork string
	upstreamAddress string
	upstreamHost    string
	upstreamPort    string
	statusText      string

	// resHeader must not be mutated after setResponse; finalizeResponse clones
	// res.Header before stripping hop-by-hop headers or applying header_down.
	resHeader http.Header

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

// String prevents caddy.ToString from reflecting over struct fields without mu
// if the internal key is ever passed to repl.GetString directly.
func (*proxyPlaceholders) String() string { return "" }

func placeholdersFor(repl *caddy.Replacer) *proxyPlaceholders {
	val, _ := repl.Get(proxyPlaceholdersKey)
	p, ok := val.(*proxyPlaceholders)
	if !ok {
		p = new(proxyPlaceholders)
		repl.Set(proxyPlaceholdersKey, p)
		repl.Map(p.replace)
	}
	return p
}

func (p *proxyPlaceholders) setUpstream(di DialInfo, requests, maxRequests, fails int) {
	p.mu.Lock()
	p.upstreamNetwork = di.Network
	p.upstreamAddress = di.Address
	p.upstreamHost = di.Host
	p.upstreamPort = di.Port
	p.upstreamRequests = requests
	p.upstreamMaxRequests = maxRequests
	p.upstreamFails = fails
	p.hasUpstream = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) setUpstreamLatency(d time.Duration) {
	p.mu.Lock()
	p.upstreamLatency = d
	p.hasUpstreamLatency = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) setResponse(res *http.Response) {
	p.mu.Lock()
	p.resHeader = res.Header
	p.statusCode = res.StatusCode
	p.statusText = res.Status
	p.hasResponse = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) setUpstreamDuration(d time.Duration) {
	p.mu.Lock()
	p.upstreamDuration = d
	p.hasUpstreamDuration = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) setRetries(retries int) {
	p.mu.Lock()
	p.retries = retries
	p.hasRetries = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) setDuration(d time.Duration) {
	p.mu.Lock()
	p.duration = d
	p.hasDuration = true
	p.mu.Unlock()
}

func (p *proxyPlaceholders) replace(key string) (any, bool) {
	suffix, ok := strings.CutPrefix(key, proxyPlaceholderPrefix)
	if !ok {
		return nil, false
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if field, ok := strings.CutPrefix(suffix, "header."); ok {
		if !p.hasResponse {
			return nil, false
		}
		vals, ok := p.resHeader[field]
		if !ok {
			return nil, false
		}
		return strings.Join(vals, ","), true
	}

	switch suffix {
	case "upstream.address":
		if !p.hasUpstream {
			return nil, false
		}
		return caddy.JoinNetworkAddress(p.upstreamNetwork, p.upstreamHost, p.upstreamPort), true
	case "upstream.hostport":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamAddress, true
	case "upstream.host":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamHost, true
	case "upstream.port":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamPort, true
	case "upstream.requests":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamRequests, true
	case "upstream.max_requests":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamMaxRequests, true
	case "upstream.fails":
		if !p.hasUpstream {
			return nil, false
		}
		return p.upstreamFails, true
	case "upstream.latency":
		if !p.hasUpstreamLatency {
			return nil, false
		}
		return p.upstreamLatency, true
	case "upstream.latency_ms":
		if !p.hasUpstreamLatency {
			return nil, false
		}
		return p.upstreamLatency.Seconds() * 1e3, true // multiply seconds to preserve decimal (see #4666)
	case "upstream.duration":
		if !p.hasUpstreamDuration {
			return nil, false
		}
		return p.upstreamDuration, true
	case "upstream.duration_ms":
		if !p.hasUpstreamDuration {
			return nil, false
		}
		return p.upstreamDuration.Seconds() * 1e3, true
	case "status_code":
		if !p.hasResponse {
			return nil, false
		}
		return p.statusCode, true
	case "status_text":
		if !p.hasResponse {
			return nil, false
		}
		return p.statusText, true
	case "duration":
		if !p.hasDuration {
			return nil, false
		}
		return p.duration, true
	case "duration_ms":
		if !p.hasDuration {
			return nil, false
		}
		return p.duration.Seconds() * 1e3, true // multiply seconds to preserve decimal (see #4666)
	case "retries":
		if !p.hasRetries {
			return nil, false
		}
		return p.retries, true
	}

	return nil, false
}
