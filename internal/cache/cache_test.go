package cache

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func TestTTLCacheExpirationAndEviction(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	c := NewTTLCache[string, int](10*time.Second, 2)
	c.now = func() time.Time { return now }

	c.Set("a", 1)
	now = now.Add(2 * time.Second)
	c.Set("b", 2)

	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Fatalf("expected a=1, got %v, %v", v, ok)
	}

	// Inserting "c" should evict oldest entry "a".
	now = now.Add(2 * time.Second)
	c.Set("c", 3)
	if _, ok := c.Get("a"); ok {
		t.Fatalf("expected oldest key a to be evicted")
	}
	if c.Len() != 2 {
		t.Fatalf("expected Len=2, got %d", c.Len())
	}

	// Advance past b's TTL (10s from t=2s -> expires at t=12s).
	now = now.Add(9 * time.Second) // t=13s
	if _, ok := c.Get("b"); ok {
		t.Fatalf("expected b to be expired")
	}
	if v, ok := c.Get("c"); !ok || v != 3 {
		t.Fatalf("expected c=3 still valid, got %v, %v", v, ok)
	}
}

func TestTTLCacheConcurrent(t *testing.T) {
	c := NewTTLCache[int, int](time.Minute, 100)
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := range 50 {
				key := (id*10 + j) % 120
				c.Set(key, j)
				c.Get(key)
			}
		}(i)
	}
	wg.Wait()
}

func TestSlidingWindowLimiter(t *testing.T) {
	l := NewSlidingWindowLimiter(2, 80*time.Millisecond, 20*time.Millisecond)
	ctx := context.Background()

	if err := l.Wait(ctx); err != nil {
		t.Fatalf("first Wait failed: %v", err)
	}
	if err := l.Wait(ctx); err != nil {
		t.Fatalf("second Wait failed: %v", err)
	}
	if err := l.Wait(ctx); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on third immediate Wait, got %v", err)
	}

	// With enough maxWait, it should succeed once the window slides.
	l2 := NewSlidingWindowLimiter(1, 30*time.Millisecond, 200*time.Millisecond)
	if err := l2.Wait(ctx); err != nil {
		t.Fatalf("l2 first Wait failed: %v", err)
	}
	start := time.Now()
	if err := l2.Wait(ctx); err != nil {
		t.Fatalf("l2 second Wait failed: %v", err)
	}
	if time.Since(start) < 20*time.Millisecond {
		t.Fatalf("expected limiter to wait for window, waited %v", time.Since(start))
	}
}
