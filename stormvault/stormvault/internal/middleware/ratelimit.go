package middleware

import (
	"net"
	"net/http"
	"sync"
	"time"
)

type RateLimiter struct {
	counters map[string]*counter
	mu       sync.RWMutex
	limit    int
	window   time.Duration
}

type counter struct {
	count     int
	windowEnd time.Time
}

func NewRateLimiter(limit int, window time.Duration) *RateLimiter {
	rl := &RateLimiter{
		counters: make(map[string]*counter),
		limit:    limit,
		window:   window,
	}
	go rl.cleanup()
	return rl
}

func (rl *RateLimiter) Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := extractIP(r)

		if rl.isExceeded(ip) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		rl.increment(ip)
		next.ServeHTTP(w, r)
	})
}

func (rl *RateLimiter) isExceeded(key string) bool {
	rl.mu.RLock()
	c, exists := rl.counters[key]
	rl.mu.RUnlock()

	if !exists {
		return false
	}

	if time.Now().After(c.windowEnd) {
		return false
	}

	return c.count >= rl.limit
}

func (rl *RateLimiter) increment(key string) {
	rl.mu.RLock()
	c, exists := rl.counters[key]
	rl.mu.RUnlock()

	now := time.Now()

	if !exists || now.After(c.windowEnd) {
		rl.mu.Lock()
		rl.counters[key] = &counter{
			count:     1,
			windowEnd: now.Add(rl.window),
		}
		rl.mu.Unlock()
		return
	}

	c.count++
}

func (rl *RateLimiter) LimitByEndpoint(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := extractIP(r) + ":" + r.URL.Path

		if rl.isExceeded(key) {
			w.Header().Set("Retry-After", "60")
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}

		rl.increment(key)
		next.ServeHTTP(w, r)
	})
}

func (rl *RateLimiter) cleanup() {
	ticker := time.NewTicker(5 * time.Minute)
	for range ticker.C {
		now := time.Now()
		rl.mu.Lock()
		for key, c := range rl.counters {
			if now.After(c.windowEnd) {
				delete(rl.counters, key)
			}
		}
		rl.mu.Unlock()
	}
}

func extractIP(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		parts := splitFirst(forwarded, ',')
		return trimSpace(parts)
	}

	realIP := r.Header.Get("X-Real-IP")
	if realIP != "" {
		return realIP
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func splitFirst(s string, sep byte) string {
	for i := 0; i < len(s); i++ {
		if s[i] == sep {
			return s[:i]
		}
	}
	return s
}

func trimSpace(s string) string {
	start := 0
	end := len(s)
	for start < end && s[start] == ' ' {
		start++
	}
	for end > start && s[end-1] == ' ' {
		end--
	}
	return s[start:end]
}
