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

// proxyPlaceholdersKey is where a replacer keeps its *proxyPlaceholders.
// It ends with a brace so that no {placeholder} can refer to it.
const proxyPlaceholdersKey = "http.reverse_proxy.placeholders}"

// proxyPlaceholders provides the {http.reverse_proxy.*} placeholders of a
// request. Most requests use few of them or none, so only the raw values are
// kept, and replacements are made when they are looked up.
type proxyPlaceholders struct {
	// connections are dialed in the background, and can use placeholders
	mu sync.RWMutex

	dialInfo                     DialInfo
	requests, maxRequests, fails int
	upstreamLatency              time.Duration
	statusCode                   int
	statusText                   string
	header                       http.Header // must not be modified
	upstreamDuration             time.Duration
	duration                     time.Duration
	retries                      int

	// whether the values above are set; kept together to avoid padding
	hasUpstream, hasUpstreamLatency, hasResponse, hasUpstreamDuration, hasDuration, hasRetries bool
}

// placeholdersFor returns the placeholders of repl, and adds them the first
// time. All proxies that handle a request share them, so that one can still
// use what an earlier one (e.g. forward_auth) has set. They're kept in repl
// itself, since a copy of the request may have its own replacer.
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

// String keeps the values from being printed (without locking)
// if a template or plugin looks up proxyPlaceholdersKey itself.
func (*proxyPlaceholders) String() string { return "" }

func (p *proxyPlaceholders) setUpstream(di DialInfo, requests, maxRequests, fails int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dialInfo, p.requests, p.maxRequests, p.fails = di, requests, maxRequests, fails
	p.hasUpstream = true
}

func (p *proxyPlaceholders) setUpstreamLatency(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upstreamLatency, p.hasUpstreamLatency = d, true
}

// setResponse replaces the response of any previous attempt. The headers
// aren't copied, so res.Header must not be modified after this.
func (p *proxyPlaceholders) setResponse(res *http.Response) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.statusCode, p.statusText, p.header = res.StatusCode, res.Status, res.Header
	p.hasResponse = true
}

func (p *proxyPlaceholders) setUpstreamDuration(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.upstreamDuration, p.hasUpstreamDuration = d, true
}

func (p *proxyPlaceholders) setDuration(d time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.duration, p.hasDuration = d, true
}

func (p *proxyPlaceholders) setRetries(n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.retries, p.hasRetries = n, true
}

// replace is a caddy.ReplacerFunc.
func (p *proxyPlaceholders) replace(key string) (any, bool) {
	name, ok := strings.CutPrefix(key, "http.reverse_proxy.")
	if !ok {
		return nil, false
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	if field, ok := strings.CutPrefix(name, "header."); ok {
		values, ok := p.header[field]
		return strings.Join(values, ","), ok
	}

	// milliseconds are calculated from seconds to preserve the decimal (see #4666)
	switch name {
	case "upstream.address":
		return p.dialInfo.String(), p.hasUpstream
	case "upstream.hostport":
		return p.dialInfo.Address, p.hasUpstream
	case "upstream.host":
		return p.dialInfo.Host, p.hasUpstream
	case "upstream.port":
		return p.dialInfo.Port, p.hasUpstream
	case "upstream.requests":
		return p.requests, p.hasUpstream
	case "upstream.max_requests":
		return p.maxRequests, p.hasUpstream
	case "upstream.fails":
		return p.fails, p.hasUpstream
	case "upstream.latency":
		return p.upstreamLatency, p.hasUpstreamLatency
	case "upstream.latency_ms":
		return p.upstreamLatency.Seconds() * 1e3, p.hasUpstreamLatency
	case "upstream.duration":
		return p.upstreamDuration, p.hasUpstreamDuration
	case "upstream.duration_ms":
		return p.upstreamDuration.Seconds() * 1e3, p.hasUpstreamDuration
	case "status_code":
		return p.statusCode, p.hasResponse
	case "status_text":
		return p.statusText, p.hasResponse
	case "duration":
		return p.duration, p.hasDuration
	case "duration_ms":
		return p.duration.Seconds() * 1e3, p.hasDuration
	case "retries":
		return p.retries, p.hasRetries
	}
	return nil, false
}
