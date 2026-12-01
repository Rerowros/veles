package arc

import (
	"testing"
)

func TestInsertion(t *testing.T) {
	cache := New[string, string](WithSize[string, string](3))
	if got, want := cache.Len(), 0; got != want {
		t.Errorf("empty cache.Len(): got %d want %d", cache.Len(), want)
	}

	const (
		k1 = "Hello"
		k2 = "Hallo"
		k3 = "Ciao"
		k4 = "Salut"

		v1 = "World"
		v2 = "Worlds"
		v3 = "Welt"
	)

	// Insert the first value
	cache.Set(k1, v1)
	if got, want := cache.Len(), 1; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v1 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v1)
	}

	// Replace existing value for a given key
	cache.Set(k1, v2)
	if got, want := cache.Len(), 1; got != want {
		t.Errorf("re-insertion: cache.Len(): got %d want %d", cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v2 {
		t.Errorf("re-insertion: cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v2)
	}

	// Add a second different key
	cache.Set(k2, v3)
	if got, want := cache.Len(), 2; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}
	if got, ok := cache.Get(k1); !ok || got != v2 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k1, got, ok, v2)
	}
	if got, ok := cache.Get(k2); !ok || got != v3 {
		t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", k2, got, ok, v3)
	}

	// Fill cache
	cache.Set(k3, v1)
	if got, want := cache.Len(), 3; got != want {
		t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
	}

	// Exceed size, this should not exceed size:
	cache.Set(k4, v1)
	if got, want := cache.Len(), 3; got != want {
		t.Errorf("insertion of key out of size: cache.Len(): got %d want %d", cache.Len(), want)
	}
}

func TestEviction(t *testing.T) {
	size := 3
	cache := New[string, string](WithSize[string, string](size))
	if got, want := cache.Len(), 0; got != want {
		t.Errorf("empty cache.Len(): got %d want %d", cache.Len(), want)
	}

	tests := []struct {
		k, v string
	}{
		{"k1", "v1"},
		{"k2", "v2"},
		{"k3", "v3"},
		{"k4", "v4"},
	}
	for i, tt := range tests[:size] {
		cache.Set(tt.k, tt.v)
		if got, want := cache.Len(), i+1; got != want {
			t.Errorf("insertion of key #%d: cache.Len(): got %d want %d", want, cache.Len(), want)
		}
	}

	// Exceed size and check we don't outgrow it:
	cache.Set(tests[size].k, tests[size].v)
	if got := cache.Len(); got != size {
		t.Errorf("insertion of overflow key #%d: cache.Len(): got %d want %d", 4, cache.Len(), size)
	}

	// Check that LRU got evicted:
	if got, ok := cache.Get(tests[0].k); ok || got != "" {
		t.Errorf("cache.Get(%v): got (%v,%t) want (<nil>,true)", tests[0].k, got, ok)
	}

	for _, tt := range tests[1:] {
		if got, ok := cache.Get(tt.k); !ok || got != tt.v {
			t.Errorf("cache.Get(%v): got (%v,%t) want (%v,true)", tt.k, got, ok, tt.v)
		}
	}
}

func TestDeleteAndReplaceInvariants(t *testing.T) {
	// Scenario 1: Delete from t2 leaving ghost in b1, then ghost-hit on b1.
	c1 := New[string, string](WithSize[string, string](2))
	c1.Set("k1", "v1")
	c1.Get("k1") // t2=[k1]
	c1.Set("k2", "v2")
	c1.Set("k3", "v3") // t1=[k3], t2=[k1], b1=[k2]
	c1.Delete("k1")    // t1=[k3], t2=[], b1=[k2]
	c1.Set("k2", "v2b")
	if got, ok := c1.Get("k2"); !ok || got != "v2b" {
		t.Fatalf("scenario 1: Get(k2) = (%q, %t), want (v2b, true)", got, ok)
	}
	if got, ok := c1.Get("k3"); !ok || got != "v3" {
		t.Fatalf("scenario 1: Get(k3) = (%q, %t), want (v3, true)", got, ok)
	}
	if c1.Len() != 2 {
		t.Fatalf("scenario 1: Len() = %d, want 2", c1.Len())
	}

	// Scenario 2: Delete from t1 leaving ghosts in b1/b2, then insert new keys.
	c2 := New[string, string](WithSize[string, string](2))
	c2.Set("k1", "v1")
	c2.Get("k1")
	c2.Set("k2", "v2")
	c2.Set("k3", "v3") // t1=[k3], t2=[k1], b1=[k2]
	c2.Delete("k3")    // t1=[], t2=[k1], b1=[k2]
	c2.Set("k4", "v4") // must not prematurely evict k1 since t1+t2 < c
	if got, ok := c2.Get("k1"); !ok || got != "v1" {
		t.Fatalf("scenario 2: k1 prematurely evicted: (%q, %t)", got, ok)
	}
	c2.Delete("k4")
	c2.Delete("k1")
	c2.Set("k5", "v5")
	if got, ok := c2.Get("k5"); !ok || got != "v5" {
		t.Fatalf("scenario 2: Get(k5) = (%q, %t), want (v5, true)", got, ok)
	}
	if c2.Len() != 1 {
		t.Fatalf("scenario 2: Len() = %d, want 1", c2.Len())
	}

	// Stress sequence mixing Set, Get, and Delete across small capacity.
	c3 := New[int, int](WithSize[int, int](4))
	for i := 0; i < 200; i++ {
		c3.Set(i%10, i)
		if i%2 == 0 {
			c3.Get((i + 3) % 10)
		}
		if i%3 == 0 {
			c3.Delete((i + 1) % 10)
		}
		if l := c3.Len(); l < 0 || l > 4 {
			t.Fatalf("step %d: invalid Len() = %d", i, l)
		}
	}
}
