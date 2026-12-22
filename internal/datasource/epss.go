package datasource

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultEPSSBaseURL = "https://api.first.org"
	epssBatchChunkSize = 100
	epssCacheTTL       = 6 * time.Hour
	epssCacheMaxItems  = 8192
)

// EPSSClient fetches exploit probability scores from FIRST.org's EPSS API.
type EPSSClient struct {
	BaseURL string
	Client  *http.Client
	cache   *cache.TTLCache[string, model.EPSSInfo]
}

// NewEPSSClient creates an EPSSClient with a 6-hour per-CVE cache.
func NewEPSSClient(client *http.Client) *EPSSClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &EPSSClient{
		BaseURL: defaultEPSSBaseURL,
		Client:  client,
		cache:   cache.NewTTLCache[string, model.EPSSInfo](epssCacheTTL, epssCacheMaxItems),
	}
}

type epssResponse struct {
	Data []struct {
		CVE        string `json:"cve"`
		EPSS       string `json:"epss"`
		Percentile string `json:"percentile"`
		Date       string `json:"date"`
	} `json:"data"`
}

// GetScores retrieves EPSS probability scores for the provided CVE IDs in chunks of 100.
func (c *EPSSClient) GetScores(ctx context.Context, cveIDs []string) (map[string]model.EPSSInfo, error) {
	out := make(map[string]model.EPSSInfo, len(cveIDs))
	if len(cveIDs) == 0 {
		return out, nil
	}

	seen := make(map[string]struct{}, len(cveIDs))
	missing := make([]string, 0, len(cveIDs))
	for _, raw := range cveIDs {
		id := strings.ToUpper(strings.TrimSpace(raw))
		if id == "" {
			continue
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		if cached, ok := c.cache.Get(id); ok {
			out[id] = cached
			continue
		}
		missing = append(missing, id)
	}

	for start := 0; start < len(missing); start += epssBatchChunkSize {
		end := min(start+epssBatchChunkSize, len(missing))
		chunk := missing[start:end]

		q := url.Values{}
		q.Set("cve", strings.Join(chunk, ","))
		endpoint := strings.TrimRight(c.BaseURL, "/") + "/data/v1/epss?" + q.Encode()

		var resp epssResponse
		if err := doJSON(ctx, c.Client, "epss", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
			return out, err
		}

		for _, d := range resp.Data {
			id := strings.ToUpper(strings.TrimSpace(d.CVE))
			if id == "" {
				continue
			}
			score, err1 := strconv.ParseFloat(strings.TrimSpace(d.EPSS), 64)
			pct, err2 := strconv.ParseFloat(strings.TrimSpace(d.Percentile), 64)
			if err1 != nil || err2 != nil {
				continue
			}
			info := model.EPSSInfo{
				Score:      score,
				Percentile: pct,
				Date:       d.Date,
			}
			c.cache.Set(id, info)
			out[id] = info
		}
	}

	return out, nil
}
