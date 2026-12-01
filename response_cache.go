package ezclassify

import (
	"container/list"
	"context"
	"sync"
	"time"
)

const defaultResponseCacheEntries = 500

type responseCacheEntry struct {
	key     string
	ready   chan struct{}
	value   any
	err     error
	expires time.Time
	waiters int
	cancel  context.CancelFunc
	pending bool
	element *list.Element
	// generation is the cache generation the entry's request was sent in.
	generation uint64
}

// filing says what becomes of a settled answer once its callers have it.
type filing struct {
	// install is false for an answer its callers receive and nothing keeps.
	install bool
	// generation, when nonzero, is the generation the answer is installed in
	// instead of the one its request was sent in. Only the answer that reported
	// a composition move names one: the generation its own move began.
	generation uint64
}

var (
	// fileNothing delivers an answer and keeps nothing from it.
	fileNothing = filing{}
	// fileInPlace installs an answer in the generation its request was sent in,
	// so a clear while it was in flight leaves nothing of it behind.
	fileInPlace = filing{install: true}
)

type responseCache struct {
	mu      sync.Mutex
	entries map[string]*responseCacheEntry
	order   list.List
	limit   int
	// generation counts clears. An answer is installed only in the generation
	// its request was sent in, unless it reported the move that began the
	// current one, so a late answer never lands in a cache cleared under it.
	generation uint64
	// now is the clock entry lifetimes are measured on. It is a field so tests
	// can move it; transport timers such as the request timeout never read it.
	now func() time.Time
}

func newResponseCache(limit int) *responseCache {
	return &responseCache{entries: make(map[string]*responseCacheEntry), limit: limit, now: time.Now}
}

// clear drops every entry, pending ones included, and returns the generation
// it begins.
func (c *responseCache) clear() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.entries = make(map[string]*responseCacheEntry)
	c.order.Init()
	c.generation++
	return c.generation
}

// install files a settled answer in the generation its filing names. The
// entry is already in place when that is the generation it was sent in and no
// clear has run since; an answer that began the current generation joins it
// unless a newer request for the same key is already there.
func (c *responseCache) install(entry *responseCacheEntry, file filing) {
	if file.generation == 0 || file.generation == entry.generation {
		return
	}
	c.remove(entry)
	if file.generation != c.generation || c.entries[entry.key] != nil {
		return
	}
	entry.generation = file.generation
	entry.element = c.order.PushFront(entry)
	c.entries[entry.key] = entry
	c.evict()
}

func (c *responseCache) evict() {
	for len(c.entries) > c.limit {
		oldest := c.order.Back().Value.(*responseCacheEntry)
		c.remove(oldest)
	}
}

func (c *responseCache) remove(entry *responseCacheEntry) {
	if c.entries[entry.key] != entry {
		return
	}
	delete(c.entries, entry.key)
	c.order.Remove(entry.element)
}

func (c *responseCache) load(ctx context.Context, key string, ttl time.Duration, pinned bool, call func(context.Context) (any, filing, error)) (any, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	entry := c.entries[key]
	if entry != nil && !entry.pending && !pinned && !c.now().Before(entry.expires) {
		c.remove(entry)
		entry = nil
	}
	if entry == nil {
		// Preserve request-scoped values without letting the first caller's
		// cancellation abort other callers waiting for the same answer.
		shared, cancel := context.WithCancel(context.WithoutCancel(ctx))
		entry = &responseCacheEntry{key: key, ready: make(chan struct{}), pending: true, cancel: cancel, generation: c.generation}
		entry.element = c.order.PushFront(entry)
		c.entries[key] = entry
		go func() {
			value, file, err := call(shared)
			c.mu.Lock()
			entry.value, entry.err, entry.pending = value, err, false
			entry.expires = c.now().Add(ttl)
			if err != nil || !file.install {
				c.remove(entry)
			} else {
				c.install(entry, file)
			}
			close(entry.ready)
			c.mu.Unlock()
			cancel()
		}()
		c.evict()
	} else {
		c.order.MoveToFront(entry.element)
	}
	if !entry.pending {
		value, err := entry.value, entry.err
		c.mu.Unlock()
		return value, err
	}
	entry.waiters++
	c.mu.Unlock()
	select {
	case <-entry.ready:
		return entry.value, entry.err
	case <-ctx.Done():
		c.mu.Lock()
		if entry.pending {
			entry.waiters--
			if entry.waiters == 0 {
				c.remove(entry)
				entry.cancel()
			}
		}
		c.mu.Unlock()
		return nil, ctx.Err()
	}
}
