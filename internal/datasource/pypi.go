package datasource

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vuln-checker-mcp/internal/model"
)

const defaultPyPIBaseURL = "https://pypi.org"

// PyPIClient queries the official PyPI JSON API for Python vulnerabilities and release metadata.
type PyPIClient struct {
	BaseURL string
	Client  *http.Client
}

// NewPyPIClient creates a PyPIClient targeting pypi.org.
func NewPyPIClient(client *http.Client) *PyPIClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &PyPIClient{
		BaseURL: defaultPyPIBaseURL,
		Client:  client,
	}
}

type pypiResponse struct {
	Info struct {
		Name         string `json:"name"`
		Version      string `json:"version"`
		Yanked       bool   `json:"yanked"`
		YankedReason string `json:"yanked_reason"`
	} `json:"info"`
	Vulnerabilities []struct {
		ID        string   `json:"id"`
		Source    string   `json:"source"`
		Link      string   `json:"link"`
		Aliases   []string `json:"aliases"`
		Summary   string   `json:"summary"`
		Details   string   `json:"details"`
		FixedIn   []string `json:"fixed_in"`
		Withdrawn *string  `json:"withdrawn"`
	} `json:"vulnerabilities"`
}

// QueryPackage checks PyPI JSON API for vulnerabilities and yanked/latest metadata.
func (c *PyPIClient) QueryPackage(ctx context.Context, pkg model.PackageQuery) (*PackageQueryResult, error) {
	if pkg.Ecosystem != model.EcosystemPython {
		return nil, nil
	}

	name := url.PathEscape(model.NormalizePyPIName(pkg.Name))
	base := strings.TrimRight(c.BaseURL, "/")
	endpoint := base + "/pypi/" + name + "/json"
	if pkg.Version != "" {
		endpoint = base + "/pypi/" + name + "/" + url.PathEscape(strings.TrimSpace(pkg.Version)) + "/json"
	}

	var resp pypiResponse
	if err := doJSON(ctx, c.Client, "pypi", http.MethodGet, endpoint, nil, nil, &resp); err != nil {
		return nil, err
	}

	meta := &model.PackageMetadata{
		Yanked:       resp.Info.Yanked,
		YankedReason: resp.Info.YankedReason,
	}
	if pkg.Version == "" {
		meta.LatestVersion = resp.Info.Version
	}

	vulns := make([]model.Vulnerability, 0, len(resp.Vulnerabilities))
	for _, item := range resp.Vulnerabilities {
		if item.Withdrawn != nil && strings.TrimSpace(*item.Withdrawn) != "" {
			continue
		}
		id := strings.TrimSpace(item.ID)
		if id == "" {
			continue
		}
		refs := dedupeStrings([]string{item.Link, item.Source})
		vulns = append(vulns, model.Vulnerability{
			ID:            id,
			Aliases:       dedupeStrings(item.Aliases),
			Summary:       strings.TrimSpace(item.Summary),
			Details:       strings.TrimSpace(item.Details),
			Severity:      model.SeverityUnknown,
			FixedVersions: dedupeStrings(item.FixedIn),
			References:    refs,
			Sources:       []string{"pypi"},
		})
	}

	return &PackageQueryResult{
		Vulnerabilities: vulns,
		Metadata:        meta,
	}, nil
}
