package cache

import (
	"context"
	"errors"
	"sync"
	"time"
)

// ErrRateLimited is returned when a sliding-window limiter cannot grant a token within maxWait.
var ErrRateLimited = errors.New("rate limit exceeded")

type entry[V any] struct {
	value     V
	expiresAt time.Time
	createdAt time.Time
}

// TTLCache is a thread-safe in-memory cache with per-entry TTL and optional max size eviction.
type TTLCache[K comparable, V any] struct {
	mu      sync.RWMutex
	items   map[K]entry[V]
	ttl     time.Duration
	maxSize int
	now     func() time.Time
}

// NewTTLCache constructs a TTLCache with the given default TTL and maxSize (<=0 means unbounded).
func NewTTLCache[K comparable, V any](ttl time.Duration, maxSize int) *TTLCache[K, V] {
	return &TTLCache[K, V]{
		items:   make(map[K]entry[V]),
		ttl:     ttl,
		maxSize: maxSize,
		now:     time.Now,
	}
}

// Get retrieves a non-expired value from the cache.
func (c *TTLCache[K, V]) Get(key K) (V, bool) {
	c.mu.RLock()
	e, ok := c.items[key]
	now := c.now()
	c.mu.RUnlock()

	if !ok {
		var zero V
		return zero, false
	}
	if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
		c.mu.Lock()
		// Re-check under write lock in case key was refreshed concurrently.
		if cur, stillExists := c.items[key]; stillExists && !cur.expiresAt.IsZero() && c.now().After(cur.expiresAt) {
			delete(c.items, key)
		}
		c.mu.Unlock()
		var zero V
		return zero, false
	}
	return e.value, true
}

// Set stores a value using the cache's default TTL.
func (c *TTLCache[K, V]) Set(key K, value V) {
	c.SetWithTTL(key, value, c.ttl)
}

// SetWithTTL stores a value using an explicit TTL.
func (c *TTLCache[K, V]) SetWithTTL(key K, value V, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()

	now := c.now()
	if c.maxSize > 0 && len(c.items) >= c.maxSize {
		if _, exists := c.items[key]; !exists {
			c.evictLocked(now)
		}
	}

	var exp time.Time
	if ttl > 0 {
		exp = now.Add(ttl)
	}
	c.items[key] = entry[V]{
		value:     value,
		expiresAt: exp,
		createdAt: now,
	}
}

func (c *TTLCache[K, V]) evictLocked(now time.Time) {
	// First purge all expired entries.
	for k, e := range c.items {
		if !e.expiresAt.IsZero() && now.After(e.expiresAt) {
			delete(c.items, k)
		}
	}
	if c.maxSize <= 0 || len(c.items) < c.maxSize {
		return
	}
	// Evict the oldest entry by createdAt.
	var oldestKey K
	var oldestTime time.Time
	first := true
	for k, e := range c.items {
		if first || e.createdAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.createdAt
			first = false
		}
	}
	if !first {
		delete(c.items, oldestKey)
	}
}

// Len returns the number of currently stored entries (including possibly expired ones).
func (c *TTLCache[K, V]) Len() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.items)
}

// SlidingWindowLimiter enforces at most limit calls within any rolling window duration.
type SlidingWindowLimiter struct {
	mu      sync.Mutex
	limit   int
	window  time.Duration
	maxWait time.Duration
	hits    []time.Time
	now     func() time.Time
}

// NewSlidingWindowLimiter creates a context-aware sliding-window rate limiter.
// maxWait caps how long Wait blocks before returning ErrRateLimited (<=0 means wait until ctx cancels).
func NewSlidingWindowLimiter(limit int, window, maxWait time.Duration) *SlidingWindowLimiter {
	if limit <= 0 {
		limit = 1
	}
	return &SlidingWindowLimiter{
		limit:   limit,
		window:  window,
		maxWait: maxWait,
		hits:    make([]time.Time, 0, limit),
		now:     time.Now,
	}
}

// Wait blocks until a slot is available, maxWait would be exceeded, or ctx is cancelled.
func (l *SlidingWindowLimiter) Wait(ctx context.Context) error {
	deadline := time.Time{}
	if l.maxWait > 0 {
		deadline = l.now().Add(l.maxWait)
	}

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		l.mu.Lock()
		now := l.now()
		cutoff := now.Add(-l.window)
		prune := 0
		for prune < len(l.hits) && !l.hits[prune].After(cutoff) {
			prune++
		}
		if prune > 0 {
			l.hits = append(l.hits[:0], l.hits[prune:]...)
		}

		if len(l.hits) < l.limit {
			l.hits = append(l.hits, now)
			l.mu.Unlock()
			return nil
		}

		waitFor := l.hits[0].Add(l.window).Sub(now)
		l.mu.Unlock()

		if !deadline.IsZero() && now.Add(waitFor).After(deadline) {
			return ErrRateLimited
		}

		if ctxDeadline, ok := ctx.Deadline(); ok && now.Add(waitFor).After(ctxDeadline) {
			return ErrRateLimited
		}

		timer := time.NewTimer(waitFor)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
