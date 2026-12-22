package datasource

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultDepsDevBaseURL = "https://api.deps.dev"
	depsDevCacheTTL       = 30 * time.Minute
	depsDevCacheMaxItems  = 2048
)

// DependencyGraph represents a resolved transitive dependency graph returned by deps.dev.
type DependencyGraph struct {
	Nodes []DependencyNode
	Edges []DependencyEdge
}

// DependencyNode identifies a package version in a dependency graph.
type DependencyNode struct {
	Package model.PackageQuery
	Bundled bool
}

// DependencyEdge links a dependent node index to a dependency node index.
type DependencyEdge struct {
	FromNode    int
	ToNode      int
	Requirement string
}

// DepsDevClient queries Google's Open Source Insights (deps.dev) v3 API.
type DepsDevClient struct {
	BaseURL      string
	Client       *http.Client
	pkgCache     *cache.TTLCache[string, string]
	advisoryCache *cache.TTLCache[string, *model.Vulnerability]
}

// NewDepsDevClient creates a DepsDevClient with TTL caches for package metadata and advisories.
func NewDepsDevClient(client *http.Client) *DepsDevClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &DepsDevClient{
		BaseURL:       defaultDepsDevBaseURL,
		Client:        client,
		pkgCache:      cache.NewTTLCache[string, string](depsDevCacheTTL, depsDevCacheMaxItems),
		advisoryCache: cache.NewTTLCache[string, *model.Vulnerability](depsDevCacheTTL, depsDevCacheMaxItems),
	}
}

func formatDepsDevName(eco model.Ecosystem, name string) string {
	if eco == model.EcosystemPython {
		return model.NormalizePyPIName(name)
	}
	return strings.TrimSpace(name)
}

func formatDepsDevVersion(eco model.Ecosystem, version string) string {
	if eco == model.EcosystemGo {
		return model.GoVersionForDepsDev(version)
	}
	return strings.TrimSpace(version)
}

type depsDevVersionResp struct {
	VersionKey struct {
		System  string `json:"system"`
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"versionKey"`
	Licenses     []string `json:"licenses"`
	IsDefault    bool     `json:"isDefault"`
	AdvisoryKeys []struct {
		ID string `json:"id"`
	} `json:"advisoryKeys"`
}

type depsDevPackageResp struct {
	Versions []struct {
		VersionKey struct {
			Version string `json:"version"`
		} `json:"versionKey"`
		IsDefault bool `json:"isDefault"`
	} `json:"versions"`
}

type depsDevAdvisoryResp struct {
	AdvisoryKey struct {
		ID string `json:"id"`
	} `json:"advisoryKey"`
	URL             string   `json:"url"`
	Title           string   `json:"title"`
	Aliases         []string `json:"aliases"`
	CVSS3Score      float64  `json:"cvss3Score"`
	CVSS3Vector     string   `json:"cvss3Vector"`
	Severity        string   `json:"severity"`
}

type depsDevDependenciesResp struct {
	Nodes []struct {
		VersionKey struct {
			System  string `json:"system"`
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"versionKey"`
		Bundled bool `json:"bundled"`
	} `json:"nodes"`
	Edges []struct {
		FromNode    int    `json:"fromNode"`
		ToNode      int    `json:"toNode"`
		Requirement string `json:"requirement"`
	} `json:"edges"`
}

// GetVersion fetches version metadata (licenses, advisories) and hydrates advisory keys.
func (c *DepsDevClient) GetVersion(ctx context.Context, pkg model.PackageQuery) (*PackageQueryResult, error) {
	if pkg.Version == "" {
		latest, err := c.GetLatestVersion(ctx, pkg.Ecosystem, pkg.Name)
		if err != nil {
			return nil, err
		}
		return &PackageQueryResult{
			Metadata: &model.PackageMetadata{LatestVersion: latest},
		}, nil
	}

	sys := pkg.Ecosystem.DepsDevName()
	name := url.PathEscape(formatDepsDevName(pkg.Ecosystem, pkg.Name))
	ver := url.PathEscape(formatDepsDevVersion(pkg.Ecosystem, pkg.Version))

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v3/systems/" + sys + "/packages/" + name + "/versions/" + ver
	var resp depsDevVersionResp
	if err := doJSON(ctx, c.Client, "deps_dev", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
		return nil, err
	}

	meta := &model.PackageMetadata{
		Licenses: dedupeStrings(resp.Licenses),
	}
	if resp.IsDefault {
		meta.LatestVersion = resp.VersionKey.Version
	}

	vulns := make([]model.Vulnerability, 0, len(resp.AdvisoryKeys))
	if len(resp.AdvisoryKeys) > 0 {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 6)
		for _, ak := range resp.AdvisoryKeys {
			id := strings.TrimSpace(ak.ID)
			if id == "" {
				continue
			}
			wg.Add(1)
			go func(advID string) {
				defer wg.Done()
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return
				}
				defer func() { <-sem }()

				v, err := c.GetAdvisory(ctx, advID)
				if err != nil {
					// Keep stub advisory ID if hydration fails.
					mu.Lock()
					vulns = append(vulns, model.Vulnerability{
						ID:       advID,
						Severity: model.SeverityUnknown,
						Sources:  []string{"deps_dev"},
					})
					mu.Unlock()
					return
				}
				mu.Lock()
				vulns = append(vulns, *v)
				mu.Unlock()
			}(id)
		}
		wg.Wait()
	}

	return &PackageQueryResult{
		Vulnerabilities: vulns,
		Metadata:        meta,
	}, nil
}

// GetAdvisory fetches full metadata for a single deps.dev advisory key.
func (c *DepsDevClient) GetAdvisory(ctx context.Context, id string) (*model.Vulnerability, error) {
	id = strings.TrimSpace(id)
	cacheKey := strings.ToUpper(id)
	if cached, ok := c.advisoryCache.Get(cacheKey); ok {
		cp := *cached
		return &cp, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v3/advisories/" + url.PathEscape(id)
	var resp depsDevAdvisoryResp
	if err := doJSON(ctx, c.Client, "deps_dev", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
		return nil, err
	}

	advID := resp.AdvisoryKey.ID
	if advID == "" {
		advID = id
	}
	v := model.Vulnerability{
		ID:       advID,
		Aliases:  dedupeStrings(resp.Aliases),
		Summary:  strings.TrimSpace(resp.Title),
		Severity: model.NormalizeSeverity(resp.Severity),
		Sources:  []string{"deps_dev"},
	}
	if resp.URL != "" {
		v.References = []string{resp.URL}
	}
	if resp.CVSS3Score > 0 || resp.CVSS3Vector != "" {
		sev := model.SeverityFromCVSS(resp.CVSS3Score)
		v.CVSS = []model.CVSSScore{{
			Version:  "3.1",
			Score:    resp.CVSS3Score,
			Vector:   resp.CVSS3Vector,
			Severity: sev,
			Source:   "deps_dev",
		}}
		if v.Severity == model.SeverityUnknown {
			v.Severity = sev
		}
	}
	if strings.HasPrefix(strings.ToUpper(advID), "MAL-") {
		v.IsMalware = true
	}

	c.advisoryCache.Set(cacheKey, &v)
	cp := v
	return &cp, nil
}

// GetLatestVersion queries deps.dev GetPackage and returns the version marked isDefault.
func (c *DepsDevClient) GetLatestVersion(ctx context.Context, eco model.Ecosystem, rawName string) (string, error) {
	normName := formatDepsDevName(eco, rawName)
	cacheKey := string(eco) + "|" + normName
	if cached, ok := c.pkgCache.Get(cacheKey); ok {
		return cached, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v3/systems/" + eco.DepsDevName() + "/packages/" + url.PathEscape(normName)
	var resp depsDevPackageResp
	if err := doJSON(ctx, c.Client, "deps_dev", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
		return "", err
	}

	latest := ""
	for _, ver := range resp.Versions {
		if ver.IsDefault {
			latest = ver.VersionKey.Version
			break
		}
	}
	if latest == "" && len(resp.Versions) > 0 {
		latest = resp.Versions[len(resp.Versions)-1].VersionKey.Version
	}
	c.pkgCache.Set(cacheKey, latest)
	return latest, nil
}

// GetDependencies fetches the resolved transitive dependency graph for a package version.
func (c *DepsDevClient) GetDependencies(ctx context.Context, pkg model.PackageQuery) (*DependencyGraph, error) {
	version := pkg.Version
	if version == "" {
		latest, err := c.GetLatestVersion(ctx, pkg.Ecosystem, pkg.Name)
		if err != nil {
			return nil, err
		}
		version = latest
	}

	sys := pkg.Ecosystem.DepsDevName()
	name := url.PathEscape(formatDepsDevName(pkg.Ecosystem, pkg.Name))
	ver := url.PathEscape(formatDepsDevVersion(pkg.Ecosystem, version))

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/v3/systems/" + sys + "/packages/" + name + "/versions/" + ver + ":dependencies"
	var resp depsDevDependenciesResp
	if err := doJSON(ctx, c.Client, "deps_dev", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
		return nil, err
	}

	graph := &DependencyGraph{
		Nodes: make([]DependencyNode, 0, len(resp.Nodes)),
		Edges: make([]DependencyEdge, 0, len(resp.Edges)),
	}
	for _, n := range resp.Nodes {
		eco, err := model.ParseEcosystem(n.VersionKey.System)
		if err != nil {
			eco = pkg.Ecosystem
		}
		graph.Nodes = append(graph.Nodes, DependencyNode{
			Package: model.PackageQuery{
				Ecosystem: eco,
				Name:      n.VersionKey.Name,
				Version:   n.VersionKey.Version,
			},
			Bundled: n.Bundled,
		})
	}
	for _, e := range resp.Edges {
		graph.Edges = append(graph.Edges, DependencyEdge{
			FromNode:    e.FromNode,
			ToNode:      e.ToNode,
			Requirement: e.Requirement,
		})
	}
	return graph, nil
}
