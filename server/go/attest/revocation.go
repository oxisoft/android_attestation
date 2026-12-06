package attest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// GoogleStatusURL is Google's attestation revocation list.
const GoogleStatusURL = "https://android.googleapis.com/attestation/status"

// maxStatusBytes bounds the response body (the real list is about 200 KB).
const maxStatusBytes = 32 << 20

// FetchRevokedSerials downloads a revocation list (url "" = GoogleStatusURL)
// and returns its serials in the format Options.RevokedSerials takes. A nil
// client means http.DefaultClient. Anything but HTTP 200 with a JSON body
// holding an "entries" object is an error. For a long-running server use a
// RevocationCache instead of fetching per request.
func FetchRevokedSerials(ctx context.Context, client *http.Client, url string) ([]string, error) {
	s, _, err := fetchStatus(ctx, client, url)
	return s, err
}

// fetchStatus also returns the freshness lifetime from Cache-Control max-age
// minus Age (-1 when the response has none).
func fetchStatus(ctx context.Context, client *http.Client, url string) ([]string, time.Duration, error) {
	if url == "" {
		url = GoogleStatusURL
	}
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, -1, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, -1, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, -1, fmt.Errorf("revocation list: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxStatusBytes+1))
	if err != nil {
		return nil, -1, err
	}
	if len(body) > maxStatusBytes {
		return nil, -1, errors.New("revocation list: response too large")
	}
	serials, err := RevokedSerialsFromStatus(body)
	if err != nil {
		return nil, -1, fmt.Errorf("revocation list: %w", err)
	}
	return serials, freshness(resp.Header), nil
}

// freshness reads Cache-Control max-age and subtracts Age; -1 if absent.
func freshness(h http.Header) time.Duration {
	maxAge := -1
	for _, part := range strings.Split(h.Get("Cache-Control"), ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok || !strings.EqualFold(k, "max-age") {
			continue
		}
		if n, err := strconv.Atoi(strings.Trim(v, `"`)); err == nil && n >= 0 {
			maxAge = n
		}
	}
	if maxAge < 0 {
		return -1
	}
	if age, err := strconv.Atoi(h.Get("Age")); err == nil && age > 0 {
		maxAge -= age
		if maxAge < 0 {
			maxAge = 0
		}
	}
	return time.Duration(maxAge) * time.Second
}

// Defaults of RevocationCache, used for zero fields.
const (
	DefaultRevocationTTL      = time.Hour
	DefaultRevocationMinTTL   = 5 * time.Minute
	DefaultRevocationMaxTTL   = 24 * time.Hour
	DefaultRevocationMaxStale = 24 * time.Hour
	DefaultRevocationRetry    = time.Minute
)

// RevocationCache keeps Google's revocation list in memory and refreshes it
// when it expires. It is safe for concurrent use; the zero value fetches
// GoogleStatusURL with http.DefaultClient.
//
// The list expires after the response's Cache-Control max-age (minus Age),
// or TTL when there is none, clamped to [MinTTL, MaxTTL]. When a refresh
// fails, the last good list keeps being served until MaxStale past its
// expiry (failed refreshes are retried at most every RetryInterval); after
// that, and before the first successful fetch, Serials returns an error and
// the caller decides whether to fail closed (reject) or open (verify
// without revocation).
//
//	cache := &attest.RevocationCache{}
//	serials, err := cache.Serials(ctx)
//	if err != nil {
//		return err // fail closed
//	}
//	r, err := attest.Verify(chain, attest.Options{Challenge: nonce, RevokedSerials: serials})
type RevocationCache struct {
	URL           string        // "" = GoogleStatusURL
	Client        *http.Client  // nil = http.DefaultClient
	TTL           time.Duration // lifetime without max-age; 0 = DefaultRevocationTTL
	MinTTL        time.Duration // 0 = DefaultRevocationMinTTL
	MaxTTL        time.Duration // 0 = DefaultRevocationMaxTTL
	MaxStale      time.Duration // 0 = DefaultRevocationMaxStale; < 0 = never serve stale
	RetryInterval time.Duration // 0 = DefaultRevocationRetry

	now func() time.Time // tests

	mu        sync.Mutex
	serials   []string
	fetchedAt time.Time
	expires   time.Time
	nextTry   time.Time
	lastErr   error
}

func orDefault(d, def time.Duration) time.Duration {
	if d == 0 {
		return def
	}
	return d
}

func (c *RevocationCache) clock() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Serials returns the current revoked serials, refreshing the list first
// when it has expired. The returned slice is a copy.
func (c *RevocationCache) Serials(ctx context.Context) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if c.fetchedAt.IsZero() || !now.Before(c.expires) {
		if c.fetchedAt.IsZero() || !now.Before(c.nextTry) {
			c.refreshLocked(ctx, now)
		}
	}
	if c.fetchedAt.IsZero() {
		return nil, fmt.Errorf("revocation list unavailable: %w", c.lastErr)
	}
	if !now.Before(c.expires) {
		maxStale := orDefault(c.MaxStale, DefaultRevocationMaxStale)
		if maxStale < 0 || !now.Before(c.expires.Add(maxStale)) {
			return nil, fmt.Errorf("revocation list stale since %s: %w",
				c.expires.UTC().Format(time.RFC3339), c.lastErr)
		}
	}
	return append([]string(nil), c.serials...), nil
}

// Refresh fetches the list now, regardless of expiry. On failure the
// previous list is kept and the error returned.
func (c *RevocationCache) Refresh(ctx context.Context) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.refreshLocked(ctx, c.clock())
}

// FetchedAt is the time of the last successful fetch (zero if none).
func (c *RevocationCache) FetchedAt() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fetchedAt
}

func (c *RevocationCache) refreshLocked(ctx context.Context, now time.Time) error {
	serials, ttl, err := fetchStatus(ctx, c.Client, c.URL)
	if err != nil {
		c.lastErr = err
		c.nextTry = now.Add(orDefault(c.RetryInterval, DefaultRevocationRetry))
		return err
	}
	if ttl < 0 {
		ttl = orDefault(c.TTL, DefaultRevocationTTL)
	}
	if lo := orDefault(c.MinTTL, DefaultRevocationMinTTL); ttl < lo {
		ttl = lo
	}
	if hi := orDefault(c.MaxTTL, DefaultRevocationMaxTTL); ttl > hi {
		ttl = hi
	}
	c.serials = serials
	c.fetchedAt = now
	c.expires = now.Add(ttl)
	c.nextTry = time.Time{}
	c.lastErr = nil
	return nil
}
