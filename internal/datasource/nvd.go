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
	defaultNVDBaseURL = "https://services.nvd.nist.gov"
	nvdCacheTTL       = 2 * time.Hour
	nvdCacheMaxItems  = 4096
)

// NVDClient queries the NIST National Vulnerability Database API 2.0 with caching and rate limiting.
type NVDClient struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
	cache   *cache.TTLCache[string, *model.Vulnerability]
	limiter *cache.SlidingWindowLimiter
}

// NewNVDClient creates an NVDClient respecting NIST's documented rate limits.
func NewNVDClient(client *http.Client, apiKey string) *NVDClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	key := strings.TrimSpace(apiKey)
	limit := 5
	maxWait := 2 * time.Second
	if key != "" {
		limit = 45
		maxWait = 5 * time.Second
	}
	return &NVDClient{
		BaseURL: defaultNVDBaseURL,
		APIKey:  key,
		Client:  client,
		cache:   cache.NewTTLCache[string, *model.Vulnerability](nvdCacheTTL, nvdCacheMaxItems),
		limiter: cache.NewSlidingWindowLimiter(limit, 31*time.Second, maxWait),
	}
}

type nvdCVSSData struct {
	Version      string  `json:"version"`
	VectorString string  `json:"vectorString"`
	BaseScore    float64 `json:"baseScore"`
	BaseSeverity string  `json:"baseSeverity"`
}

type nvdMetricEntry struct {
	Source   string      `json:"source"`
	Type     string      `json:"type"`
	CVSSData nvdCVSSData `json:"cvssData"`
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V40 []nvdMetricEntry `json:"cvssMetricV40"`
				V31 []nvdMetricEntry `json:"cvssMetricV31"`
				V30 []nvdMetricEntry `json:"cvssMetricV30"`
				V2  []struct {
					Source       string      `json:"source"`
					Type         string      `json:"type"`
					BaseSeverity string      `json:"baseSeverity"`
					CVSSData     nvdCVSSData `json:"cvssData"`
				} `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Lang  string `json:"lang"`
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
			References []struct {
				URL string `json:"url"`
			} `json:"references"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// GetCVE fetches a single CVE record from NVD API 2.0.
func (c *NVDClient) GetCVE(ctx context.Context, cveID string) (*model.Vulnerability, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	if cached, ok := c.cache.Get(cveID); ok {
		cp := *cached
		return &cp, nil
	}

	if err := c.limiter.Wait(ctx); err != nil {
		if errors.Is(err, cache.ErrRateLimited) {
			return nil, fmt.Errorf("%w: nvd rate limiter busy (set NVD_API_KEY to raise limit)", ErrRateLimited)
		}
		return nil, err
	}

	q := url.Values{}
	q.Set("cveId", cveID)
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/rest/json/cves/2.0?" + q.Encode()

	headers := map[string]string{}
	if c.APIKey != "" {
		headers["apiKey"] = c.APIKey
	}

	var resp nvdResponse
	if err := doJSON(ctx, c.Client, "nvd", http.MethodGet, endpoint, nil, headers, &resp); err != nil {
		return nil, err
	}
	if len(resp.Vulnerabilities) == 0 {
		return nil, fmt.Errorf("%w: %s not in NVD", ErrNotFound, cveID)
	}

	v := convertNVDEntry(resp.Vulnerabilities[0])
	c.cache.Set(cveID, &v)
	cp := v
	return &cp, nil
}

func convertNVDEntry(entry struct {
	CVE struct {
		ID           string `json:"id"`
		Published    string `json:"published"`
		LastModified string `json:"lastModified"`
		Descriptions []struct {
			Lang  string `json:"lang"`
			Value string `json:"value"`
		} `json:"descriptions"`
		Metrics struct {
			V40 []nvdMetricEntry `json:"cvssMetricV40"`
			V31 []nvdMetricEntry `json:"cvssMetricV31"`
			V30 []nvdMetricEntry `json:"cvssMetricV30"`
			V2  []struct {
				Source       string      `json:"source"`
				Type         string      `json:"type"`
				BaseSeverity string      `json:"baseSeverity"`
				CVSSData     nvdCVSSData `json:"cvssData"`
			} `json:"cvssMetricV2"`
		} `json:"metrics"`
		Weaknesses []struct {
			Description []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"description"`
		} `json:"weaknesses"`
		References []struct {
			URL string `json:"url"`
		} `json:"references"`
	} `json:"cve"`
}) model.Vulnerability {
	cve := entry.CVE
	v := model.Vulnerability{
		ID:        strings.ToUpper(strings.TrimSpace(cve.ID)),
		Severity:  model.SeverityUnknown,
		Published: cve.Published,
		Modified:  cve.LastModified,
		Sources:   []string{"nvd"},
	}

	for _, d := range cve.Descriptions {
		if strings.EqualFold(d.Lang, "en") {
			v.Details = strings.TrimSpace(d.Value)
			break
		}
	}
	if v.Details == "" && len(cve.Descriptions) > 0 {
		v.Details = strings.TrimSpace(cve.Descriptions[0].Value)
	}

	addMetric := func(entries []nvdMetricEntry, fallbackVer string) {
		if len(entries) == 0 {
			return
		}
		// Prefer Primary assessment if present.
		picked := entries[0]
		for _, e := range entries {
			if strings.EqualFold(e.Type, "Primary") {
				picked = e
				break
			}
		}
		ver := picked.CVSSData.Version
		if ver == "" {
			ver = fallbackVer
		}
		sev := model.NormalizeSeverity(picked.CVSSData.BaseSeverity)
		if sev == model.SeverityUnknown {
			sev = model.SeverityFromCVSS(picked.CVSSData.BaseScore)
		}
		v.CVSS = append(v.CVSS, model.CVSSScore{
			Version:  ver,
			Score:    picked.CVSSData.BaseScore,
			Vector:   picked.CVSSData.VectorString,
			Severity: sev,
			Source:   "nvd",
		})
	}

	addMetric(cve.Metrics.V40, "4.0")
	addMetric(cve.Metrics.V31, "3.1")
	addMetric(cve.Metrics.V30, "3.0")

	if len(cve.Metrics.V2) > 0 {
		picked := cve.Metrics.V2[0]
		for _, e := range cve.Metrics.V2 {
			if strings.EqualFold(e.Type, "Primary") {
				picked = e
				break
			}
		}
		sev := model.NormalizeSeverity(picked.BaseSeverity)
		if sev == model.SeverityUnknown {
			sev = model.SeverityFromCVSS(picked.CVSSData.BaseScore)
		}
		v.CVSS = append(v.CVSS, model.CVSSScore{
			Version:  "2.0",
			Score:    picked.CVSSData.BaseScore,
			Vector:   picked.CVSSData.VectorString,
			Severity: sev,
			Source:   "nvd",
		})
	}

	// Highest version preferred for top-level severity, else max score.
	for _, sc := range v.CVSS {
		if sc.Severity != model.SeverityUnknown {
			v.Severity = sc.Severity
			break
		}
	}

	var cwes []string
	for _, w := range cve.Weaknesses {
		for _, d := range w.Description {
			val := strings.TrimSpace(d.Value)
			if val == "" || strings.EqualFold(val, "NVD-CWE-noinfo") || strings.EqualFold(val, "NVD-CWE-Other") {
				continue
			}
			cwes = append(cwes, val)
		}
	}
	v.CWEs = dedupeStrings(cwes)

	refs := make([]string, 0, len(cve.References))
	for _, r := range cve.References {
		if r.URL != "" {
			refs = append(refs, r.URL)
		}
	}
	v.References = dedupeStrings(refs)
	return v
}
