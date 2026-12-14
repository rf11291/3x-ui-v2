package controller

import (
	"sync"
	"time"
)

type loginWindow struct {
	until    time.Time
	attempts int
}
type loginLimiter struct {
	mu        sync.Mutex
	sources   map[string]loginWindow
	nextSweep time.Time
}

// Reserve an attempt before checking the password to include concurrent requests.
func (l *loginLimiter) allow(ip string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sources == nil {
		l.sources = make(map[string]loginWindow)
	}
	if !now.Before(l.nextSweep) {
		for k, v := range l.sources {
			if !now.Before(v.until) {
				delete(l.sources, k)
			}
		}
		l.nextSweep = now.Add(time.Minute)
	}
	w, known := l.sources[ip]
	if !known && len(l.sources) >= 16384 {
		return false
	}
	if !now.Before(w.until) {
		w = loginWindow{until: now.Add(5 * time.Minute)}
	}
	if w.attempts >= 10 {
		return false
	}
	w.attempts++
	l.sources[ip] = w
	return true
}
func (l *loginLimiter) clear(ip string) { l.mu.Lock(); defer l.mu.Unlock(); delete(l.sources, ip) }
