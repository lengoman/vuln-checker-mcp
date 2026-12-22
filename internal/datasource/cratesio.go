package datasource

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultCratesIOBaseURL = "https://crates.io"
	cratesIOCacheTTL       = 30 * time.Minute
	cratesIOCacheMaxItems  = 2048
)

// CratesIOClient queries crates.io registry metadata (yanked status, licenses, latest stable version)
// while respecting crates.io's 1 request/second crawler policy.
type CratesIOClient struct {
	BaseURL string
	Client  *http.Client
	cache   *cache.TTLCache[string, *model.PackageMetadata]
	limiter *cache.SlidingWindowLimiter
}

// NewCratesIOClient creates a CratesIOClient targeting crates.io with caching and 1 req/s rate limiting.
func NewCratesIOClient(client *http.Client) *CratesIOClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &CratesIOClient{
		BaseURL: defaultCratesIOBaseURL,
		Client:  client,
		cache:   cache.NewTTLCache[string, *model.PackageMetadata](cratesIOCacheTTL, cratesIOCacheMaxItems),
		limiter: cache.NewSlidingWindowLimiter(1, time.Second, 2*time.Second),
	}
}

type cratesIOVersionResp struct {
	Version struct {
		Num     string `json:"num"`
		Yanked  bool   `json:"yanked"`
		License string `json:"license"`
	} `json:"version"`
}

type cratesIOCrateResp struct {
	Crate struct {
		Name             string `json:"name"`
		MaxStableVersion string `json:"max_stable_version"`
		MaxVersion       string `json:"max_version"`
	} `json:"crate"`
}

// QueryPackage retrieves crates.io metadata for a Rust crate (and optional version).
func (c *CratesIOClient) QueryPackage(ctx context.Context, pkg model.PackageQuery) (*PackageQueryResult, error) {
	if pkg.Ecosystem != model.EcosystemRust {
		return nil, nil
	}

	name := strings.TrimSpace(pkg.Name)
	version := strings.TrimSpace(pkg.Version)
	cacheKey := name + "|" + version
	if cached, ok := c.cache.Get(cacheKey); ok {
		cp := *cached
		return &PackageQueryResult{Metadata: &cp}, nil
	}

	if err := c.limiter.Wait(ctx); err != nil {
		if errors.Is(err, cache.ErrRateLimited) {
			return nil, fmt.Errorf("%w: crates.io rate limiter busy (1 req/s policy)", ErrRateLimited)
		}
		return nil, err
	}

	base := strings.TrimRight(c.BaseURL, "/")
	var meta model.PackageMetadata
	if version != "" {
		endpoint := base + "/api/v1/crates/" + url.PathEscape(name) + "/" + url.PathEscape(version)
		var resp cratesIOVersionResp
		if err := doJSON(ctx, c.Client, "crates_io", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
			return nil, err
		}
		meta.Yanked = resp.Version.Yanked
		if resp.Version.Yanked {
			meta.YankedReason = "version yanked on crates.io"
		}
		if lic := strings.TrimSpace(resp.Version.License); lic != "" {
			meta.Licenses = []string{lic}
		}
	} else {
		endpoint := base + "/api/v1/crates/" + url.PathEscape(name)
		var resp cratesIOCrateResp
		if err := doJSON(ctx, c.Client, "crates_io", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
			return nil, err
		}
		latest := strings.TrimSpace(resp.Crate.MaxStableVersion)
		if latest == "" {
			latest = strings.TrimSpace(resp.Crate.MaxVersion)
		}
		meta.LatestVersion = latest
	}

	cp := meta
	c.cache.Set(cacheKey, &cp)
	return &PackageQueryResult{Metadata: &meta}, nil
}
