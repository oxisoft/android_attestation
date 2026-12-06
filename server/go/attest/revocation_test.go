package attest

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// statusServer serves a revocation list; fail switches it to HTTP 500.
type statusServer struct {
	*httptest.Server
	hits         atomic.Int32
	fail         atomic.Bool
	body         atomic.Value // string
	cacheControl string
	age          string
}

func newStatusServer(t *testing.T, body, cacheControl string) *statusServer {
	s := &statusServer{cacheControl: cacheControl}
	s.body.Store(body)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if s.fail.Load() {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		if s.cacheControl != "" {
			w.Header().Set("Cache-Control", s.cacheControl)
		}
		if s.age != "" {
			w.Header().Set("Age", s.age)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(s.body.Load().(string)))
	}))
	t.Cleanup(s.Close)
	return s
}

const statusTwo = `{"entries":{"00ABC":{"status":"REVOKED","reason":"KEY_COMPROMISE"},"c35747a084470c3135aeefe2b8d40cd6":{"status":"SUSPENDED"}}}`

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (f *fakeClock) now() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return f.t }
func (f *fakeClock) add(d time.Duration) {
	f.mu.Lock()
	f.t = f.t.Add(d)
	f.mu.Unlock()
}

func newClock() *fakeClock { return &fakeClock{t: time.Date(2026, 12, 6, 7, 0, 0, 0, time.UTC)} }

func sorted(s []string) []string {
	s = append([]string(nil), s...)
	sort.Strings(s)
	return s
}

func TestFetchRevokedSerials(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "")
	got, err := FetchRevokedSerials(context.Background(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"abc", "c35747a084470c3135aeefe2b8d40cd6"}
	if g := sorted(got); strings.Join(g, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", g, want)
	}
}

func TestFetchRevokedSerialsErrors(t *testing.T) {
	for name, body := range map[string]string{
		"malformed":  `{"entries":`,
		"no entries": `{"other":{}}`,
		"html":       `<html></html>`,
	} {
		srv := newStatusServer(t, body, "")
		if _, err := FetchRevokedSerials(context.Background(), srv.Client(), srv.URL); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	srv := newStatusServer(t, statusTwo, "")
	srv.fail.Store(true)
	_, err := FetchRevokedSerials(context.Background(), srv.Client(), srv.URL)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("non-200: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := FetchRevokedSerials(ctx, srv.Client(), srv.URL); err == nil {
		t.Fatal("cancelled context: no error")
	}
}

func TestFreshness(t *testing.T) {
	cases := []struct {
		cc, age string
		want    time.Duration
	}{
		{"public, max-age=86400", "", 24 * time.Hour},
		{"public, max-age=86400", "12024", (86400 - 12024) * time.Second},
		{"max-age=10", "99", 0},
		{"no-cache", "", -1},
		{"", "", -1},
		{"MAX-AGE=60", "", time.Minute},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.cc != "" {
			h.Set("Cache-Control", c.cc)
		}
		if c.age != "" {
			h.Set("Age", c.age)
		}
		if got := freshness(h); got != c.want {
			t.Errorf("%q age %q: got %v, want %v", c.cc, c.age, got, c.want)
		}
	}
}

func TestRevocationCacheMaxAge(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "public, max-age=7200")
	srv.age = "600"
	clk := newClock()
	c := &RevocationCache{URL: srv.URL, Client: srv.Client(), now: clk.now}
	ctx := context.Background()
	if s, err := c.Serials(ctx); err != nil || len(s) != 2 {
		t.Fatalf("first: %v %v", s, err)
	}
	clk.add(109 * time.Minute) // max-age 2 h minus Age 10 min = 110 min
	if _, err := c.Serials(ctx); err != nil {
		t.Fatal(err)
	}
	if n := srv.hits.Load(); n != 1 {
		t.Fatalf("refetched before max-age: %d hits", n)
	}
	srv.body.Store(`{"entries":{"ff":{"status":"REVOKED"}}}`)
	clk.add(time.Minute)
	s, err := c.Serials(ctx)
	if err != nil || len(s) != 1 || s[0] != "ff" {
		t.Fatalf("after max-age: %v %v", s, err)
	}
	if n := srv.hits.Load(); n != 2 {
		t.Fatalf("want 2 hits, got %d", n)
	}
}

func TestRevocationCacheTTLClamp(t *testing.T) {
	ctx := context.Background()
	// No max-age: TTL is used.
	srv := newStatusServer(t, statusTwo, "")
	clk := newClock()
	c := &RevocationCache{URL: srv.URL, Client: srv.Client(), TTL: 30 * time.Minute, now: clk.now}
	_, _ = c.Serials(ctx)
	clk.add(29 * time.Minute)
	_, _ = c.Serials(ctx)
	clk.add(time.Minute)
	_, _ = c.Serials(ctx)
	if n := srv.hits.Load(); n != 2 {
		t.Fatalf("TTL: want 2 hits, got %d", n)
	}
	// max-age=1 is raised to MinTTL, max-age of a week cut to MaxTTL.
	low := newStatusServer(t, statusTwo, "max-age=1")
	c = &RevocationCache{URL: low.URL, Client: low.Client(), now: clk.now}
	_, _ = c.Serials(ctx)
	clk.add(DefaultRevocationMinTTL - time.Second)
	_, _ = c.Serials(ctx)
	if n := low.hits.Load(); n != 1 {
		t.Fatalf("MinTTL: want 1 hit, got %d", n)
	}
	high := newStatusServer(t, statusTwo, "max-age=604800")
	c = &RevocationCache{URL: high.URL, Client: high.Client(), MaxTTL: 2 * time.Hour, now: clk.now}
	_, _ = c.Serials(ctx)
	clk.add(2 * time.Hour)
	_, _ = c.Serials(ctx)
	if n := high.hits.Load(); n != 2 {
		t.Fatalf("MaxTTL: want 2 hits, got %d", n)
	}
}

func TestRevocationCacheStale(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "max-age=3600")
	clk := newClock()
	c := &RevocationCache{URL: srv.URL, Client: srv.Client(), MaxStale: 6 * time.Hour, now: clk.now}
	ctx := context.Background()
	if _, err := c.Serials(ctx); err != nil {
		t.Fatal(err)
	}
	fetched := c.FetchedAt()
	srv.fail.Store(true)

	// Expired, refresh fails: last good list within MaxStale.
	clk.add(time.Hour)
	s, err := c.Serials(ctx)
	if err != nil || len(s) != 2 {
		t.Fatalf("stale within limit: %v %v", s, err)
	}
	if n := srv.hits.Load(); n != 2 {
		t.Fatalf("want a refresh attempt, %d hits", n)
	}
	// Failed refreshes are retried at most every RetryInterval.
	clk.add(30 * time.Second)
	_, _ = c.Serials(ctx)
	if n := srv.hits.Load(); n != 2 {
		t.Fatalf("retried before RetryInterval: %d hits", n)
	}
	clk.add(30 * time.Second)
	_, _ = c.Serials(ctx)
	if n := srv.hits.Load(); n != 3 {
		t.Fatalf("no retry after RetryInterval: %d hits", n)
	}
	if !c.FetchedAt().Equal(fetched) {
		t.Fatal("FetchedAt moved on a failed refresh")
	}

	// Past MaxStale: error, no serials.
	clk.add(6 * time.Hour) // expired at +1 h, limit +7 h, now +7 h 1 min
	s, err = c.Serials(ctx)
	if err == nil || s != nil || !strings.Contains(err.Error(), "stale") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("past limit: %v %v", s, err)
	}

	// Recovery.
	srv.fail.Store(false)
	clk.add(time.Minute)
	if s, err = c.Serials(ctx); err != nil || len(s) != 2 {
		t.Fatalf("recovered: %v %v", s, err)
	}
}

func TestRevocationCacheNoStale(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "max-age=3600")
	clk := newClock()
	c := &RevocationCache{URL: srv.URL, Client: srv.Client(), MaxStale: -1, now: clk.now}
	ctx := context.Background()
	if _, err := c.Serials(ctx); err != nil {
		t.Fatal(err)
	}
	srv.fail.Store(true)
	clk.add(time.Hour)
	if _, err := c.Serials(ctx); err == nil {
		t.Fatal("MaxStale < 0 served a stale list")
	}
}

func TestRevocationCacheFirstFetchFails(t *testing.T) {
	srv := newStatusServer(t, `not json`, "")
	c := &RevocationCache{URL: srv.URL, Client: srv.Client()}
	ctx := context.Background()
	if _, err := c.Serials(ctx); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("got %v", err)
	}
	// Without a list every call tries again (nothing to serve meanwhile).
	srv.body.Store(statusTwo)
	if s, err := c.Serials(ctx); err != nil || len(s) != 2 {
		t.Fatalf("second: %v %v", s, err)
	}
}

func TestRevocationCacheRefreshAndCopy(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "max-age=3600")
	c := &RevocationCache{URL: srv.URL, Client: srv.Client()}
	ctx := context.Background()
	if err := c.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	s, _ := c.Serials(ctx)
	s[0] = "mutated"
	s2, _ := c.Serials(ctx)
	for _, v := range s2 {
		if v == "mutated" {
			t.Fatal("Serials returned the internal slice")
		}
	}
	srv.fail.Store(true)
	if err := c.Refresh(ctx); err == nil {
		t.Fatal("Refresh hid an error")
	}
	if s, err := c.Serials(ctx); err != nil || len(s) != 2 {
		t.Fatalf("failed Refresh dropped the list: %v %v", s, err)
	}
	if n := srv.hits.Load(); n != 2 {
		t.Fatalf("want 2 hits, got %d", n)
	}
}

func TestRevocationCacheConcurrent(t *testing.T) {
	srv := newStatusServer(t, statusTwo, "max-age=1")
	clk := newClock()
	c := &RevocationCache{URL: srv.URL, Client: srv.Client(), MinTTL: time.Second, now: clk.now}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				if i == 0 && j%10 == 0 {
					clk.add(2 * time.Second)
				}
				if i == 1 && j%7 == 0 {
					_ = c.Refresh(ctx)
				}
				s, err := c.Serials(ctx)
				if err != nil || len(s) != 2 {
					t.Errorf("concurrent: %v %v", s, err)
					return
				}
				_ = c.FetchedAt()
			}
		}(i)
	}
	wg.Wait()
	if n := srv.hits.Load(); n > 20 {
		t.Fatalf("too many fetches: %d", n)
	}
}

func TestRevocationCacheVerify(t *testing.T) {
	// The cache output plugs straight into Options: revoke a fixture cert
	// (same serial as TestRevokedSerialRejected, upper case + leading zeros).
	chain := googleChain(t)
	srv := newStatusServer(t, `{"entries":{"00E8FA196314D2FA18":{"status":"REVOKED"}}}`, "")
	c := &RevocationCache{URL: srv.URL, Client: srv.Client()}
	s, err := c.Serials(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r, err := Verify(chain, Options{Challenge: challenge, RevokedSerials: s})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Revoked || r.OK() {
		t.Fatalf("revoked leaf not caught: %+v", r)
	}
}
