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

package caddy

import (
	"bytes"
	"container/list"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"

	"github.com/caddyserver/caddy/v2/internal/systemd"
)

// NewReplacer returns a new Replacer.
func NewReplacer() *Replacer {
	state := &replacerState{
		mu:     new(sync.RWMutex),
		static: make(map[string]any),
	}
	state.root.state = state
	state.initialProviders = []replacementProvider{
		globalDefaultReplacementProvider{},
		fileReplacementProvider{},
		ReplacerFunc(state.fromStatic),
	}
	state.providers.Store(&state.initialProviders)
	return &state.root
}

// NewEmptyReplacer returns a new Replacer,
// without the global default replacements.
func NewEmptyReplacer() *Replacer {
	state := &replacerState{
		mu:     new(sync.RWMutex),
		static: make(map[string]any),
	}
	state.root.state = state
	state.initialProviders = []replacementProvider{
		ReplacerFunc(state.fromStatic),
	}
	state.providers.Store(&state.initialProviders)
	return &state.root
}

// Replacer can replace values in strings.
// A default/empty Replacer is not valid;
// use NewReplacer to make one.
type Replacer struct {
	state    *replacerState
	skipFile bool
}

type replacerState struct {
	// mu is allocated separately so RLock/RUnlock atomic traffic in fromStatic
	// stays off the cache line holding providers and static.
	mu     *sync.RWMutex
	static map[string]any
	// providers holds an append-only slice of replacementProvider.
	// Readers load the slice header lock-free; writers hold mu and must only
	// append (never mutating or truncating indices < len(old)) before publishing
	// a new slice header via Store so concurrent readers never race with writes
	// to indices >= len(old).
	providers        atomic.Pointer[[]replacementProvider]
	initialProviders []replacementProvider
	root             Replacer
}

func (s *replacerState) loadProviders() []replacementProvider {
	if p := s.providers.Load(); p != nil {
		return *p
	}
	return nil
}

// WithoutFile returns a view of the current Replacer
// without support for the {file.*} placeholder, which
// may be unsafe in some contexts. It shares static
// variables and providers with r.
//
// EXPERIMENTAL: Subject to change or removal.
func (r *Replacer) WithoutFile() *Replacer {
	return &Replacer{state: r.state, skipFile: true}
}

// Map adds mapFunc to the list of value providers.
// mapFunc will be executed only at replace-time.
func (r *Replacer) Map(mapFunc ReplacerFunc) {
	r.state.mu.Lock()
	next := append(r.state.loadProviders(), mapFunc)
	r.state.providers.Store(&next)
	r.state.mu.Unlock()
}

// GetOrAddProvider returns the registered ReplacementProvider of exact type T on r.
// If none is registered yet, it calls newProvider outside any lock to create one,
// appends it to r's providers, and returns it. Because newProvider runs unlocked,
// concurrent first callers for the same type T may each invoke newProvider; only the
// first registered instance is kept and returned to all callers, and losing instances
// are discarded.
//
// Type matching is exact: an interface type T does not match a concrete provider
// registered earlier (or vice versa).
//
// EXPERIMENTAL: Subject to change or removal.
func GetOrAddProvider[T ReplacementProvider](r *Replacer, newProvider func() T) T {
	for _, p := range r.state.loadProviders() {
		if wp, ok := p.(wrappedReplacementProvider[T]); ok {
			return wp.provider
		}
	}

	created := newProvider()

	r.state.mu.Lock()
	providers := r.state.loadProviders()
	for _, p := range providers {
		if wp, ok := p.(wrappedReplacementProvider[T]); ok {
			r.state.mu.Unlock()
			return wp.provider
		}
	}
	next := append(providers, wrappedReplacementProvider[T]{provider: created})
	r.state.providers.Store(&next)
	r.state.mu.Unlock()
	return created
}

// Set sets a custom variable to a static value.
func (r *Replacer) Set(variable string, value any) {
	r.state.mu.Lock()
	r.state.static[variable] = value
	r.state.mu.Unlock()
}

// Get gets a value from the replacer. It returns
// the value and whether the variable was known.
func (r *Replacer) Get(variable string) (any, bool) {
	for _, mapFunc := range r.state.loadProviders() {
		if r.skipFile {
			if _, ok := mapFunc.(fileReplacementProvider); ok {
				continue
			}
		}
		if val, ok := mapFunc.replace(variable); ok {
			return val, true
		}
	}
	return nil, false
}

// GetString is the same as Get, but coerces the value to a
// string representation as efficiently as possible.
func (r *Replacer) GetString(variable string) (string, bool) {
	s, found := r.Get(variable)
	return ToString(s), found
}

// Delete removes a variable with a static value
// that was created using Set.
func (r *Replacer) Delete(variable string) {
	r.state.mu.Lock()
	delete(r.state.static, variable)
	r.state.mu.Unlock()
}

// DeleteByPrefix removes all static variables with
// keys starting with the given prefix
func (r *Replacer) DeleteByPrefix(prefix string) {
	r.state.mu.Lock()
	for key := range r.state.static {
		if strings.HasPrefix(key, prefix) {
			delete(r.state.static, key)
		}
	}
	r.state.mu.Unlock()
}

// fromStatic provides values from s.static.
func (s *replacerState) fromStatic(key string) (any, bool) {
	s.mu.RLock()
	val, ok := s.static[key]
	s.mu.RUnlock()
	return val, ok
}

// ReplaceOrErr is like ReplaceAll, but any placeholders
// that are empty or not recognized will cause an error to
// be returned.
func (r *Replacer) ReplaceOrErr(input string, errOnEmpty, errOnUnknown bool) (string, error) {
	return r.replace(input, "", false, errOnEmpty, errOnUnknown, nil)
}

// ReplaceKnown is like ReplaceAll but only replaces
// placeholders that are known (recognized). Unrecognized
// placeholders will remain in the output.
func (r *Replacer) ReplaceKnown(input, empty string) string {
	out, _ := r.replace(input, empty, false, false, false, nil)
	return out
}

// ReplaceAll efficiently replaces placeholders in input with
// their values. All placeholders are replaced in the output
// whether they are recognized or not. Values that are empty
// string will be substituted with empty.
func (r *Replacer) ReplaceAll(input, empty string) string {
	out, _ := r.replace(input, empty, true, false, false, nil)
	return out
}

// ReplaceFunc is the same as ReplaceAll, but calls f for every
// replacement to be made, in case f wants to change or inspect
// the replacement.
func (r *Replacer) ReplaceFunc(input string, f ReplacementFunc) (string, error) {
	return r.replace(input, "", true, false, false, f)
}

func (r *Replacer) replace(input, empty string,
	treatUnknownAsEmpty, errOnEmpty, errOnUnknown bool,
	f ReplacementFunc,
) (string, error) {
	if !strings.Contains(input, string(phOpen)) && !strings.Contains(input, string(phClose)) {
		return input, nil
	}

	var sb strings.Builder

	// it is reasonable to assume that the output
	// will be approximately as long as the input
	sb.Grow(len(input))

	// iterate the input to find each placeholder
	var lastWriteCursor int

	// fail fast if too many placeholders are unclosed
	var unclosedCount int

	// {file.*} lookups hit the disk, so repeats within one call are memoized
	var files *fileCache

scan:
	for i := 0; i < len(input); i++ {
		// check for escaped braces
		if i > 0 && input[i-1] == phEscape && (input[i] == phClose || input[i] == phOpen) {
			sb.WriteString(input[lastWriteCursor : i-1])
			lastWriteCursor = i
			continue
		}

		if input[i] != phOpen {
			continue
		}

		// our iterator is now on an unescaped open brace (start of placeholder)

		// too many unclosed placeholders in absolutely ridiculous input can be extremely slow (issue #4170)
		if unclosedCount > 100 {
			return "", fmt.Errorf("too many unclosed placeholders")
		}

		// find the end of the placeholder
		end := strings.Index(input[i:], string(phClose)) + i
		if end < i {
			unclosedCount++
			continue
		}

		// if necessary look for the first closing brace that is not escaped
		for end > 0 && end < len(input)-1 && input[end-1] == phEscape {
			nextEnd := strings.Index(input[end+1:], string(phClose))
			if nextEnd < 0 {
				unclosedCount++
				continue scan
			}
			end += nextEnd + 1
		}

		// write the substring from the last cursor to this point
		sb.WriteString(input[lastWriteCursor:i])

		// trim opening bracket
		key := input[i+1 : end]

		// try to get a value for this key, handle empty values accordingly
		var val any
		var found bool
		isFileKey := strings.HasPrefix(key, filePrefix)
		if files == nil && isFileKey && r.hasFileProvider() {
			files = new(fileCache)
		}
		if files != nil && isFileKey {
			val, found = files.get(key, r.Get)
		} else {
			val, found = r.Get(key)
		}
		if !found {
			// placeholder is unknown (unrecognized); handle accordingly
			if errOnUnknown {
				return "", fmt.Errorf("unrecognized placeholder %s%s%s",
					string(phOpen), key, string(phClose))
			} else if !treatUnknownAsEmpty {
				// if treatUnknownAsEmpty is true, we'll handle an empty
				// val later; so only continue otherwise
				lastWriteCursor = i
				continue
			}
		}

		// apply any transformations
		if f != nil {
			var err error
			val, err = f(key, val)
			if err != nil {
				return "", err
			}
		}

		// convert val to a string as efficiently as possible
		valStr := ToString(val)

		// write the value; if it's empty, either return
		// an error or write a default value
		if valStr == "" {
			if errOnEmpty {
				return "", fmt.Errorf("evaluated placeholder %s%s%s is empty",
					string(phOpen), key, string(phClose))
			} else if empty != "" {
				sb.WriteString(empty)
			}
		} else {
			sb.WriteString(valStr)
		}

		// advance cursor to end of placeholder
		i = end
		lastWriteCursor = i + 1
	}

	// flush any unwritten remainder
	sb.WriteString(input[lastWriteCursor:])

	return sb.String(), nil
}

// ToString returns val as a string, as efficiently as possible.
// EXPERIMENTAL: may be changed or removed later.
func ToString(val any) string {
	switch v := val.(type) {
	case nil:
		return ""
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	case error:
		return v.Error()
	case byte:
		return string(v)
	case []byte:
		return string(v)
	case []rune:
		return string(v)
	case int:
		return strconv.Itoa(v)
	case int32:
		return strconv.Itoa(int(v))
	case int64:
		return strconv.Itoa(int(v))
	case uint:
		return strconv.FormatUint(uint64(v), 10)
	case uint32:
		return strconv.FormatUint(uint64(v), 10)
	case uint64:
		return strconv.FormatUint(v, 10)
	case float32:
		return strconv.FormatFloat(float64(v), 'f', -1, 32)
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64)
	case bool:
		if v {
			return "true"
		}
		return "false"
	default:
		return fmt.Sprintf("%+v", v)
	}
}

// ReplacerFunc is a function that returns a replacement for the
// given key along with true if the function is able to service
// that key (even if the value is blank). If the function does
// not recognize the key, false should be returned.
type ReplacerFunc func(key string) (any, bool)

func (f ReplacerFunc) replace(key string) (any, bool) {
	return f(key)
}

// ReplacementProvider lazily supplies replacement values for a Replacer.
//
// EXPERIMENTAL: Subject to change or removal.
type ReplacementProvider interface {
	Replace(key string) (any, bool)
}

type wrappedReplacementProvider[T ReplacementProvider] struct {
	provider T
}

func (p wrappedReplacementProvider[T]) replace(key string) (any, bool) {
	return p.provider.Replace(key)
}

// replacementProvider is a type that can provide replacements
// for placeholders. Allows for type assertion to determine
// which type of provider it is.
type replacementProvider interface {
	replace(key string) (any, bool)
}

// fileReplacementProvider handles {file.*} replacements,
// reading a file from disk and replacing with its contents.
type fileReplacementProvider struct{}

func (f fileReplacementProvider) replace(key string) (any, bool) {
	if !strings.HasPrefix(key, filePrefix) {
		return nil, false
	}

	filename := key[len(filePrefix):]
	maxSize := 1024 * 1024
	body, err := readFileIntoBuffer(filename, maxSize)
	if err != nil {
		wd, _ := os.Getwd()
		Log().Error("placeholder: failed to read file",
			zap.String("file", filename),
			zap.String("working_dir", wd),
			zap.Error(err))
		return nil, true
	}
	body = bytes.TrimSuffix(body, []byte("\n"))
	body = bytes.TrimSuffix(body, []byte("\r"))
	return string(body), true
}

func (r *Replacer) hasFileProvider() bool {
	if r.skipFile {
		return false
	}
	for _, p := range r.state.loadProviders() {
		if _, ok := p.(fileReplacementProvider); ok {
			return true
		}
	}
	return false
}

// fileCache memoizes {file.*} lookups for one replace call. Contents live in a
// byte-bounded LRU; misses and empty results cost no more than their key.
type fileCache struct {
	lru          *list.List
	entries      map[string]*list.Element
	size         int
	emptyResults map[string]any
}

type fileCacheEntry struct {
	key  string
	val  any
	size int
}

func (c *fileCache) get(key string, load func(string) (any, bool)) (any, bool) {
	if el, ok := c.entries[key]; ok {
		c.lru.MoveToFront(el)
		return el.Value.(*fileCacheEntry).val, true
	}
	if val, ok := c.emptyResults[key]; ok {
		return val, true
	}

	val, found := load(key)
	if !found {
		return val, found
	}
	switch s, isStr := val.(string); {
	case val == nil || (isStr && s == ""):
		if c.emptyResults == nil {
			c.emptyResults = make(map[string]any)
		}
		c.emptyResults[key] = val
	case isStr && len(s) <= maxFileCacheBytes:
		c.add(key, val, len(s))
	}
	return val, found
}

func (c *fileCache) add(key string, val any, size int) {
	if c.lru == nil {
		c.lru = list.New()
		c.entries = make(map[string]*list.Element)
	}
	for c.size+size > maxFileCacheBytes {
		evicted := c.lru.Remove(c.lru.Back()).(*fileCacheEntry)
		delete(c.entries, evicted.key)
		c.size -= evicted.size
	}
	c.entries[key] = c.lru.PushFront(&fileCacheEntry{key: key, val: val, size: size})
	c.size += size
}

// globalDefaultReplacementProvider handles replacements
// that can be used in any context, such as system variables,
// time, or environment variables.
type globalDefaultReplacementProvider struct{}

func (f globalDefaultReplacementProvider) replace(key string) (any, bool) {
	// check environment variable
	const envPrefix = "env."
	if strings.HasPrefix(key, envPrefix) {
		return os.Getenv(key[len(envPrefix):]), true
	}
	if name, ok := strings.CutPrefix(key, systemdListenPrefix); ok {
		descriptor, err := systemd.ListenFD(name)
		if err != nil {
			return nil, false
		}
		return descriptor, true
	}

	switch key {
	case "system.hostname":
		// OK if there is an error; just return empty string
		name, _ := os.Hostname()
		return name, true
	case "system.slash":
		return string(filepath.Separator), true
	case "system.os":
		return runtime.GOOS, true
	case "system.wd":
		// OK if there is an error; just return empty string
		wd, _ := os.Getwd()
		return wd, true
	case "system.arch":
		return runtime.GOARCH, true
	case "time.now":
		return nowFunc(), true
	case "time.now.http":
		// According to the comment for http.TimeFormat, the timezone must be in UTC
		// to generate the correct format.
		// https://github.com/caddyserver/caddy/issues/5773
		return nowFunc().UTC().Format(http.TimeFormat), true
	case "time.now.rfc3339":
		return nowFunc().Format(time.RFC3339), true
	case "time.now.common_log":
		return nowFunc().Format("02/Jan/2006:15:04:05 -0700"), true
	case "time.now.year":
		return strconv.Itoa(nowFunc().Year()), true
	case "time.now.unix":
		return strconv.FormatInt(nowFunc().Unix(), 10), true
	case "time.now.unix_ms":
		return strconv.FormatInt(nowFunc().UnixNano()/int64(time.Millisecond), 10), true
	}

	return nil, false
}

// readFileIntoBuffer reads the file at filePath into a size limited buffer.
func readFileIntoBuffer(filename string, size int) ([]byte, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	// io.LimitReader ensures we never read more than 'size' bytes.
	// io.ReadAll starts with a small buffer and grows it as needed,
	// preventing a massive 1MB allocation for small files.
	return io.ReadAll(io.LimitReader(file, int64(size)))
}

// ReplacementFunc is a function that is called when a
// replacement is being performed. It receives the
// variable (i.e. placeholder name) and the value that
// will be the replacement, and returns the value that
// will actually be the replacement, or an error. Note
// that errors are sometimes ignored by replacers.
type ReplacementFunc func(variable string, val any) (any, error)

// nowFunc is a variable so tests can change it
// in order to obtain a deterministic time.
var nowFunc = time.Now

// ReplacerCtxKey is the context key for a replacer.
const ReplacerCtxKey CtxKey = "replacer"

const phOpen, phClose, phEscape = '{', '}', '\\'

const filePrefix = "file."

const systemdListenPrefix = "systemd.listen."

// maxFileCacheBytes bounds the memoized file contents to 8 MiB (8,388,608 bytes) per replace call.
const maxFileCacheBytes = 8 << 20
