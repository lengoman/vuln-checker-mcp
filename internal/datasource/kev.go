package datasource

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"time"

	"vuln-checker-mcp/internal/model"
)

const (
	defaultKEVFeedURL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	kevCacheTTL       = 6 * time.Hour
)

// KEVClient loads and caches CISA's Known Exploited Vulnerabilities (KEV) catalog.
type KEVClient struct {
	FeedURL string
	Client  *http.Client

	mu        sync.Mutex
	catalog   map[string]model.KEVInfo
	expiresAt time.Time
	now       func() time.Time
}

// NewKEVClient creates a KEVClient with a 6-hour in-memory catalog cache.
func NewKEVClient(client *http.Client) *KEVClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &KEVClient{
		FeedURL: defaultKEVFeedURL,
		Client:  client,
		now:     time.Now,
	}
}

type kevFeed struct {
	Vulnerabilities []struct {
		CVEID                      string `json:"cveID"`
		VendorProject              string `json:"vendorProject"`
		Product                    string `json:"product"`
		VulnerabilityName          string `json:"vulnerabilityName"`
		DateAdded                  string `json:"dateAdded"`
		DueDate                    string `json:"dueDate"`
		RequiredAction             string `json:"requiredAction"`
		KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
	} `json:"vulnerabilities"`
}

func (c *KEVClient) load(ctx context.Context) (map[string]model.KEVInfo, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.catalog != nil && c.now().Before(c.expiresAt) {
		return c.catalog, nil
	}

	var feed kevFeed
	if err := doJSON(ctx, c.Client, "cisa_kev", http.MethodGet, c.FeedURL, nil, nil, &feed); err != nil {
		return nil, err
	}

	m := make(map[string]model.KEVInfo, len(feed.Vulnerabilities))
	for _, item := range feed.Vulnerabilities {
		id := strings.ToUpper(strings.TrimSpace(item.CVEID))
		if id == "" {
			continue
		}
		m[id] = model.KEVInfo{
			InCatalog:         true,
			DateAdded:         item.DateAdded,
			DueDate:           item.DueDate,
			RequiredAction:    item.RequiredAction,
			KnownRansomware:   item.KnownRansomwareCampaignUse,
			VulnerabilityName: item.VulnerabilityName,
			VendorProject:     item.VendorProject,
			Product:           item.Product,
		}
	}
	c.catalog = m
	c.expiresAt = c.now().Add(kevCacheTTL)
	return c.catalog, nil
}

// Lookup returns KEV metadata for a single CVE ID, or nil if it is not in the catalog.
func (c *KEVClient) Lookup(ctx context.Context, cveID string) (*model.KEVInfo, error) {
	cat, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	info, ok := cat[strings.ToUpper(strings.TrimSpace(cveID))]
	if !ok {
		return nil, nil
	}
	cp := info
	return &cp, nil
}

// LookupBatch returns KEV entries for all matching CVE IDs.
func (c *KEVClient) LookupBatch(ctx context.Context, cveIDs []string) (map[string]model.KEVInfo, error) {
	if len(cveIDs) == 0 {
		return map[string]model.KEVInfo{}, nil
	}
	cat, err := c.load(ctx)
	if err != nil {
		return nil, err
	}
	out := make(map[string]model.KEVInfo)
	for _, id := range cveIDs {
		norm := strings.ToUpper(strings.TrimSpace(id))
		if info, ok := cat[norm]; ok {
			out[norm] = info
		}
	}
	return out, nil
}
