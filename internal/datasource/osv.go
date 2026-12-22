package datasource

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultOSVBaseURL    = "https://api.osv.dev"
	osvBatchChunkSize    = 1000
	osvHydrationWorkers  = 8
	osvVulnCacheTTL      = 30 * time.Minute
	osvVulnCacheMaxItems = 4096
)

// OSVClient queries OSV.dev (which aggregates Go, PySEC, GHSA, Maven, npm, and CVE advisories).
type OSVClient struct {
	BaseURL string
	Client  *http.Client
	cache   *cache.TTLCache[string, *model.Vulnerability]
}

// NewOSVClient creates an OSVClient with default endpoint and TTL caching.
func NewOSVClient(client *http.Client) *OSVClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &OSVClient{
		BaseURL: defaultOSVBaseURL,
		Client:  client,
		cache:   cache.NewTTLCache[string, *model.Vulnerability](osvVulnCacheTTL, osvVulnCacheMaxItems),
	}
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQueryRequest struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version,omitempty"`
}

type osvQueryResponse struct {
	Vulns []osvVuln `json:"vulns"`
}

type osvBatchRequest struct {
	Queries []osvQueryRequest `json:"queries"`
}

type osvBatchResponse struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
	} `json:"results"`
}

type osvSeverity struct {
	Type  string `json:"type"`
	Score string `json:"score"`
}

type osvReference struct {
	Type string `json:"type"`
	URL  string `json:"url"`
}

type osvEvent struct {
	Introduced   string `json:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty"`
}

type osvRange struct {
	Type   string     `json:"type"`
	Events []osvEvent `json:"events"`
}

type osvEcosystemImport struct {
	Path    string   `json:"path"`
	Symbols []string `json:"symbols"`
}

type osvAffected struct {
	Package           osvPackage      `json:"package"`
	Ranges            []osvRange      `json:"ranges"`
	EcosystemSpecific json.RawMessage `json:"ecosystem_specific,omitempty"`
	DatabaseSpecific  json.RawMessage `json:"database_specific,omitempty"`
}

type osvVuln struct {
	ID               string          `json:"id"`
	Summary          string          `json:"summary"`
	Details          string          `json:"details"`
	Aliases          []string        `json:"aliases"`
	Published        string          `json:"published"`
	Modified         string          `json:"modified"`
	Withdrawn        string          `json:"withdrawn"`
	Severity         []osvSeverity   `json:"severity"`
	Affected         []osvAffected   `json:"affected"`
	References       []osvReference  `json:"references"`
	DatabaseSpecific json.RawMessage `json:"database_specific,omitempty"`
}

func toOSVQuery(pkg model.PackageQuery) osvQueryRequest {
	ver := pkg.Version
	if pkg.Ecosystem == model.EcosystemGo {
		ver = model.GoVersionForOSV(ver)
	}
	return osvQueryRequest{
		Package: osvPackage{
			Name:      pkg.Name,
			Ecosystem: pkg.Ecosystem.OSVName(),
		},
		Version: ver,
	}
}

// QueryPackage queries OSV /v1/query for a single package.
func (c *OSVClient) QueryPackage(ctx context.Context, pkg model.PackageQuery) ([]model.Vulnerability, error) {
	var resp osvQueryResponse
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1/query"
	if err := doJSON(ctx, c.Client, "osv", http.MethodPost, endpoint, toOSVQuery(pkg), nil, &resp); err != nil {
		return nil, err
	}
	out := make([]model.Vulnerability, 0, len(resp.Vulns))
	for _, raw := range resp.Vulns {
		v := convertOSVVuln(raw, "osv")
		c.cache.Set(strings.ToUpper(v.ID), &v)
		out = append(out, v)
	}
	return out, nil
}

// QueryBatch queries OSV /v1/querybatch in chunks of 1000 and hydrates full records concurrently.
func (c *OSVClient) QueryBatch(ctx context.Context, pkgs []model.PackageQuery) ([][]model.Vulnerability, error) {
	results := make([][]model.Vulnerability, len(pkgs))
	if len(pkgs) == 0 {
		return results, nil
	}

	idsByPkg := make([][]string, len(pkgs))
	uniqueIDSet := make(map[string]struct{})
	uniqueIDs := make([]string, 0)

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1/querybatch"
	for start := 0; start < len(pkgs); start += osvBatchChunkSize {
		end := min(start+osvBatchChunkSize, len(pkgs))
		queries := make([]osvQueryRequest, 0, end-start)
		for _, p := range pkgs[start:end] {
			queries = append(queries, toOSVQuery(p))
		}

		var resp osvBatchResponse
		if err := doJSON(ctx, c.Client, "osv", http.MethodPost, endpoint, osvBatchRequest{Queries: queries}, nil, &resp); err != nil {
			return nil, err
		}

		for i := 0; i < len(resp.Results) && start+i < len(pkgs); i++ {
			for _, stub := range resp.Results[i].Vulns {
				id := strings.TrimSpace(stub.ID)
				if id == "" {
					continue
				}
				idsByPkg[start+i] = append(idsByPkg[start+i], id)
				key := strings.ToUpper(id)
				if _, seen := uniqueIDSet[key]; !seen {
					uniqueIDSet[key] = struct{}{}
					uniqueIDs = append(uniqueIDs, id)
				}
			}
		}
	}

	// Hydrate unique vulnerability IDs concurrently.
	hydrated := make(map[string]model.Vulnerability, len(uniqueIDs))
	var mu sync.Mutex
	var firstErr error

	jobs := make(chan string, len(uniqueIDs))
	for _, id := range uniqueIDs {
		jobs <- id
	}
	close(jobs)

	workers := min(osvHydrationWorkers, max(1, len(uniqueIDs)))
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				if ctx.Err() != nil {
					return
				}
				v, err := c.GetVulnerability(ctx, id)
				if err != nil {
					mu.Lock()
					if firstErr == nil && !errors.Is(err, ErrNotFound) {
						firstErr = err
					}
					mu.Unlock()
					continue
				}
				mu.Lock()
				hydrated[strings.ToUpper(id)] = *v
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	for i, ids := range idsByPkg {
		if len(ids) == 0 {
			continue
		}
		list := make([]model.Vulnerability, 0, len(ids))
		for _, id := range ids {
			if v, ok := hydrated[strings.ToUpper(id)]; ok {
				list = append(list, v)
			}
		}
		results[i] = list
	}

	// Return partial hydrated results alongside nil error unless nothing could be fetched.
	if len(hydrated) == 0 && len(uniqueIDs) > 0 && firstErr != nil {
		return nil, firstErr
	}
	return results, nil
}

// GetVulnerability retrieves a single OSV record by ID with TTL caching.
func (c *OSVClient) GetVulnerability(ctx context.Context, id string) (*model.Vulnerability, error) {
	id = strings.TrimSpace(id)
	cacheKey := strings.ToUpper(id)
	if cached, ok := c.cache.Get(cacheKey); ok {
		cp := *cached
		return &cp, nil
	}

	var raw osvVuln
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v1/vulns/" + url.PathEscape(id)
	if err := doJSON(ctx, c.Client, "osv", http.MethodGet, endpoint, nil, nil, &raw); err != nil {
		return nil, err
	}
	v := convertOSVVuln(raw, "osv")
	c.cache.Set(cacheKey, &v)
	cp := v
	return &cp, nil
}

func convertOSVVuln(raw osvVuln, sourceName string) model.Vulnerability {
	v := model.Vulnerability{
		ID:        strings.TrimSpace(raw.ID),
		Aliases:   dedupeStrings(raw.Aliases),
		Summary:   strings.TrimSpace(raw.Summary),
		Details:   strings.TrimSpace(raw.Details),
		Severity:  model.SeverityUnknown,
		Published: raw.Published,
		Modified:  raw.Modified,
		Withdrawn: raw.Withdrawn,
		Sources:   []string{sourceName},
	}

	// Extract database_specific fields (severity, cwe_ids).
	if len(raw.DatabaseSpecific) > 0 {
		var dbSpec struct {
			Severity string   `json:"severity"`
			CWEIDs   []string `json:"cwe_ids"`
		}
		if err := json.Unmarshal(raw.DatabaseSpecific, &dbSpec); err == nil {
			if sev := model.NormalizeSeverity(dbSpec.Severity); sev != model.SeverityUnknown {
				v.Severity = sev
			}
			v.CWEs = append(v.CWEs, dbSpec.CWEIDs...)
		}
	}

	// Parse OSV severity vectors.
	for _, s := range raw.Severity {
		score := model.CVSSScore{
			Version: normalizeOSVCVSSType(s.Type),
			Vector:  strings.TrimSpace(s.Score),
			Source:  sourceName,
		}
		v.CVSS = append(v.CVSS, score)
	}

	// Parse affected ranges, fixed versions, and Go symbols.
	var fixed []string
	for _, aff := range raw.Affected {
		eco := parseEcosystemFromOSV(aff.Package.Ecosystem)
		var symbols []string
		if len(aff.EcosystemSpecific) > 0 {
			var ecoSpec struct {
				Imports []osvEcosystemImport `json:"imports"`
				Affects *struct {
					Functions []string `json:"functions"`
				} `json:"affects"`
			}
			if err := json.Unmarshal(aff.EcosystemSpecific, &ecoSpec); err == nil {
				for _, imp := range ecoSpec.Imports {
					for _, sym := range imp.Symbols {
						if imp.Path != "" {
							symbols = append(symbols, imp.Path+"."+sym)
						} else {
							symbols = append(symbols, sym)
						}
					}
				}
				if ecoSpec.Affects != nil {
					symbols = append(symbols, ecoSpec.Affects.Functions...)
				}
			}
		}
		symbols = dedupeStrings(symbols)

		for _, r := range aff.Ranges {
			var current model.AffectedRange
			hasOpen := false
			for _, ev := range r.Events {
				if ev.Introduced != "" {
					if hasOpen {
						v.Affected = append(v.Affected, current)
					}
					current = model.AffectedRange{
						Ecosystem:  eco,
						Package:    aff.Package.Name,
						Introduced: ev.Introduced,
						Symbols:    symbols,
					}
					hasOpen = true
				} else if ev.Fixed != "" {
					if !hasOpen {
						current = model.AffectedRange{
							Ecosystem: eco,
							Package:   aff.Package.Name,
							Symbols:   symbols,
						}
					}
					current.Fixed = ev.Fixed
					fixed = append(fixed, ev.Fixed)
					v.Affected = append(v.Affected, current)
					hasOpen = false
				} else if ev.LastAffected != "" {
					if !hasOpen {
						current = model.AffectedRange{
							Ecosystem: eco,
							Package:   aff.Package.Name,
							Symbols:   symbols,
						}
					}
					current.LastAffected = ev.LastAffected
					v.Affected = append(v.Affected, current)
					hasOpen = false
				}
			}
			if hasOpen {
				v.Affected = append(v.Affected, current)
			}
		}
	}
	v.FixedVersions = dedupeStrings(fixed)

	// Parse references.
	refs := make([]string, 0, len(raw.References))
	for _, r := range raw.References {
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}
	v.References = dedupeStrings(refs)
	v.CWEs = dedupeStrings(v.CWEs)

	if strings.HasPrefix(strings.ToUpper(v.ID), "MAL-") {
		v.IsMalware = true
	}
	return v
}

func normalizeOSVCVSSType(t string) string {
	switch strings.ToUpper(strings.TrimSpace(t)) {
	case "CVSS_V4":
		return "4.0"
	case "CVSS_V3":
		return "3.1"
	case "CVSS_V2":
		return "2.0"
	default:
		return strings.TrimSpace(t)
	}
}
