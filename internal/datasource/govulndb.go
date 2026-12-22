package datasource

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultGoVulnDBBaseURL = "https://vuln.go.dev"
	goVulnDBCacheTTL       = time.Hour
	goVulnDBMaxVulnCache   = 2048
)

type goVulnIndexEntry struct {
	Path  string `json:"path"`
	Vulns []struct {
		ID       string `json:"id"`
		Modified string `json:"modified"`
		Fixed    string `json:"fixed"`
	} `json:"vulns"`
}

// GoVulnDBClient queries the official Go Vulnerability Database (vuln.go.dev).
type GoVulnDBClient struct {
	BaseURL string
	Client  *http.Client

	mu        sync.Mutex
	index     map[string][]string // module path -> GO-* IDs
	expiresAt time.Time
	now       func() time.Time

	vulnCache *cache.TTLCache[string, *osvVuln]
}

// NewGoVulnDBClient creates a GoVulnDBClient with a 1-hour index and advisory cache.
func NewGoVulnDBClient(client *http.Client) *GoVulnDBClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &GoVulnDBClient{
		BaseURL:   defaultGoVulnDBBaseURL,
		Client:    client,
		now:       time.Now,
		vulnCache: cache.NewTTLCache[string, *osvVuln](goVulnDBCacheTTL, goVulnDBMaxVulnCache),
	}
}

func (c *GoVulnDBClient) loadIndex(ctx context.Context) (map[string][]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.index != nil && c.now().Before(c.expiresAt) {
		return c.index, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/index/modules.json.gz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("govulndb build index request: %w", err)
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("govulndb fetch index: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &HTTPError{Source: "govulndb", StatusCode: resp.StatusCode}
	}

	raw, err := readAllCapped(resp.Body, MaxResponseBytes)
	if err != nil {
		return nil, fmt.Errorf("govulndb read index: %w", err)
	}

	// Support gzipped payload as served by vuln.go.dev, and fall back to plain JSON for tests.
	payload := raw
	if len(raw) >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("govulndb gunzip index: %w", err)
		}
		defer gr.Close()
		payload, err = readAllCapped(gr, MaxResponseBytes)
		if err != nil {
			return nil, fmt.Errorf("govulndb read gunzipped index: %w", err)
		}
	}

	var entries []goVulnIndexEntry
	if err := json.Unmarshal(payload, &entries); err != nil {
		return nil, fmt.Errorf("govulndb decode index: %w", err)
	}

	idx := make(map[string][]string, len(entries))
	for _, entry := range entries {
		ids := make([]string, 0, len(entry.Vulns))
		for _, v := range entry.Vulns {
			if id := strings.TrimSpace(v.ID); id != "" {
				ids = append(ids, id)
			}
		}
		if entry.Path != "" && len(ids) > 0 {
			idx[entry.Path] = dedupeStrings(ids)
		}
	}
	c.index = idx
	c.expiresAt = c.now().Add(goVulnDBCacheTTL)
	return c.index, nil
}

func (c *GoVulnDBClient) fetchRaw(ctx context.Context, goID string) (*osvVuln, error) {
	goID = strings.TrimSpace(goID)
	cacheKey := strings.ToUpper(goID)
	if cached, ok := c.vulnCache.Get(cacheKey); ok {
		return cached, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/ID/" + url.PathEscape(goID) + ".json"
	var raw osvVuln
	if err := doJSON(ctx, c.Client, "govulndb", http.MethodGet, endpoint, nil, nil, &raw); err != nil {
		return nil, err
	}
	c.vulnCache.Set(cacheKey, &raw)
	return &raw, nil
}

// GetVulnerability retrieves a single Go vulnerability record by GO-* ID.
func (c *GoVulnDBClient) GetVulnerability(ctx context.Context, goID string) (*model.Vulnerability, error) {
	raw, err := c.fetchRaw(ctx, goID)
	if err != nil {
		return nil, err
	}
	v := convertOSVVuln(*raw, "govulndb")
	return &v, nil
}

// QueryPackage checks a Go module (or stdlib/subpackage) against vuln.go.dev and filters by semver ranges.
func (c *GoVulnDBClient) QueryPackage(ctx context.Context, pkg model.PackageQuery) ([]model.Vulnerability, error) {
	if pkg.Ecosystem != model.EcosystemGo {
		return nil, nil
	}

	idx, err := c.loadIndex(ctx)
	if err != nil {
		return nil, err
	}

	modPath := strings.TrimSpace(pkg.Name)
	if strings.EqualFold(modPath, "stdlib") || strings.EqualFold(modPath, "go") {
		modPath = "std"
	}

	candidateIDs, matchedPath := lookupGoModuleIDs(idx, modPath)
	if len(candidateIDs) == 0 {
		return nil, nil
	}

	sv := model.GoVersionForSemver(pkg.Version)
	checkVersion := pkg.Version != "" && semver.IsValid(sv)

	out := make([]model.Vulnerability, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 6)
	for _, id := range candidateIDs {
		wg.Add(1)
		go func(goID string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			defer func() { <-sem }()

			raw, err := c.fetchRaw(ctx, goID)
			if err != nil {
				return
			}
			if checkVersion && !goVulnAffectsVersion(*raw, matchedPath, sv) {
				return
			}
			v := convertOSVVuln(*raw, "govulndb")
			mu.Lock()
			out = append(out, v)
			mu.Unlock()
		}(id)
	}
	wg.Wait()
	return out, nil
}

// lookupGoModuleIDs matches exact module path or walks parent paths for subpackages (e.g., golang.org/x/net/http2).
func lookupGoModuleIDs(idx map[string][]string, path string) ([]string, string) {
	if ids, ok := idx[path]; ok {
		return ids, path
	}
	cur := path
	for {
		lastSlash := strings.LastIndex(cur, "/")
		if lastSlash <= 0 {
			break
		}
		cur = cur[:lastSlash]
		if ids, ok := idx[cur]; ok {
			return ids, cur
		}
	}
	return nil, path
}

func goVulnAffectsVersion(raw osvVuln, modulePath, sv string) bool {
	matchedAnyRange := false
	for _, aff := range raw.Affected {
		if aff.Package.Name != "" && aff.Package.Name != modulePath && modulePath != "std" && modulePath != "cmd" {
			continue
		}
		for _, r := range aff.Ranges {
			if !strings.EqualFold(r.Type, "SEMVER") {
				continue
			}
			matchedAnyRange = true
			if semverEventsMatch(r.Events, sv) {
				return true
			}
		}
	}
	// If the advisory had no SEMVER ranges for this module, keep it rather than silently dropping.
	return !matchedAnyRange
}

func semverEventsMatch(events []osvEvent, sv string) bool {
	inRange := false
	for _, ev := range events {
		if ev.Introduced != "" {
			if ev.Introduced == "0" {
				inRange = true
			} else {
				intro := model.GoVersionForSemver(ev.Introduced)
				if semver.IsValid(intro) && semver.Compare(sv, intro) >= 0 {
					inRange = true
				}
			}
		}
		if ev.Fixed != "" {
			fixed := model.GoVersionForSemver(ev.Fixed)
			if semver.IsValid(fixed) && semver.Compare(sv, fixed) >= 0 {
				inRange = false
			}
		}
		if ev.LastAffected != "" {
			last := model.GoVersionForSemver(ev.LastAffected)
			if semver.IsValid(last) && semver.Compare(sv, last) > 0 {
				inRange = false
			}
		}
	}
	return inRange
}
