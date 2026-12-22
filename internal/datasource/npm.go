package datasource

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"vuln-checker-mcp/internal/model"
)

const defaultNPMBaseURL = "https://registry.npmjs.org"

var ghsaIDRE = regexp.MustCompile(`GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}`)

// NPMClient queries the npm registry bulk security advisory endpoint.
type NPMClient struct {
	BaseURL string
	Client  *http.Client
}

// NewNPMClient creates an NPMClient targeting registry.npmjs.org.
func NewNPMClient(client *http.Client) *NPMClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &NPMClient{
		BaseURL: defaultNPMBaseURL,
		Client:  client,
	}
}

type npmBulkAdvisory struct {
	ID                 any      `json:"id"`
	URL                string   `json:"url"`
	Title              string   `json:"title"`
	Severity           string   `json:"severity"`
	VulnerableVersions string   `json:"vulnerable_versions"`
	PatchedVersions    *string  `json:"patched_versions"`
	Recommendation     string   `json:"recommendation"`
	CWE                []string `json:"cwe"`
	CVSS               *struct {
		Score        float64 `json:"score"`
		VectorString string  `json:"vectorString"`
	} `json:"cvss"`
}

// QueryBatch queries npm's /-/npm/v1/security/advisories/bulk for JavaScript packages with versions.
// Returned map keys are package names.
func (c *NPMClient) QueryBatch(ctx context.Context, pkgs []model.PackageQuery) (map[string][]model.Vulnerability, error) {
	payload := make(map[string][]string)
	for _, p := range pkgs {
		if p.Ecosystem != model.EcosystemJavaScript || strings.TrimSpace(p.Version) == "" {
			continue
		}
		versions := payload[p.Name]
		found := false
		for _, v := range versions {
			if v == p.Version {
				found = true
				break
			}
		}
		if !found {
			payload[p.Name] = append(versions, p.Version)
		}
	}
	if len(payload) == 0 {
		return map[string][]model.Vulnerability{}, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/-/npm/v1/security/advisories/bulk"
	var resp map[string][]npmBulkAdvisory
	if err := doJSON(ctx, c.Client, "npm", http.MethodPost, endpoint, payload, nil, &resp); err != nil {
		return nil, err
	}

	out := make(map[string][]model.Vulnerability, len(resp))
	for pkgName, advisories := range resp {
		vulns := make([]model.Vulnerability, 0, len(advisories))
		for _, adv := range advisories {
			id := extractNPMID(adv)
			sev := model.NormalizeSeverity(adv.Severity)
			v := model.Vulnerability{
				ID:       id,
				Summary:  strings.TrimSpace(adv.Title),
				Severity: sev,
				CWEs:     dedupeStrings(adv.CWE),
				Sources:  []string{"npm"},
			}
			if adv.URL != "" {
				v.References = []string{adv.URL}
			}
			if adv.CVSS != nil && (adv.CVSS.Score > 0 || adv.CVSS.VectorString != "") {
				cvssSev := model.SeverityFromCVSS(adv.CVSS.Score)
				v.CVSS = []model.CVSSScore{{
					Version:  "3.1",
					Score:    adv.CVSS.Score,
					Vector:   adv.CVSS.VectorString,
					Severity: cvssSev,
					Source:   "npm",
				}}
				if v.Severity == model.SeverityUnknown {
					v.Severity = cvssSev
				}
			}
			patched := ""
			if adv.PatchedVersions != nil {
				patched = strings.TrimSpace(*adv.PatchedVersions)
				if cleaned := cleanNPMPatchedVersion(patched); cleaned != "" {
					v.FixedVersions = []string{cleaned}
				}
			}
			if adv.VulnerableVersions != "" || patched != "" {
				v.Affected = []model.AffectedRange{{
					Ecosystem: model.EcosystemJavaScript,
					Package:   pkgName,
					RangeExpr: adv.VulnerableVersions,
					Fixed:     cleanNPMPatchedVersion(patched),
				}}
			}
			vulns = append(vulns, v)
		}
		out[pkgName] = vulns
	}
	return out, nil
}

func extractNPMID(adv npmBulkAdvisory) string {
	if match := ghsaIDRE.FindString(adv.URL); match != "" {
		return match
	}
	if adv.ID != nil {
		return fmt.Sprintf("NPM-%v", adv.ID)
	}
	return "NPM-UNKNOWN"
}

func cleanNPMPatchedVersion(expr string) string {
	expr = strings.TrimSpace(expr)
	if expr == "" || expr == "<0.0.0" {
		return ""
	}
	return strings.TrimSpace(strings.TrimPrefix(expr, ">="))
}
