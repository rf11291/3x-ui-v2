package controller

import (
	"testing"
	"time"
)

func TestLoginLimiter(t *testing.T) {
	var l loginLimiter
	now := time.Now()
	for range 10 {
		if !l.allow("a", now) {
			t.Fatal("early block")
		}
	}
	if l.allow("a", now) || !l.allow("b", now) || !l.allow("a", now.Add(5*time.Minute)) {
		t.Fatal("limit, isolation or expiration failed")
	}
}
