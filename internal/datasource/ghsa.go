package datasource

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"vuln-checker-mcp/internal/cache"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultGHSABaseURL = "https://api.github.com"
	ghsaCacheTTL       = 30 * time.Minute
	ghsaCacheMaxItems  = 2048
)

// GHSAClient queries the GitHub Advisory Database REST API.
type GHSAClient struct {
	BaseURL string
	Token   string
	Client  *http.Client
	cache   *cache.TTLCache[string, *model.Vulnerability]
}

// NewGHSAClient creates a GHSAClient with optional GITHUB_TOKEN bearer authentication.
func NewGHSAClient(client *http.Client, token string) *GHSAClient {
	if client == nil {
		client = NewHTTPClient(30 * time.Second)
	}
	return &GHSAClient{
		BaseURL: defaultGHSABaseURL,
		Token:   strings.TrimSpace(token),
		Client:  client,
		cache:   cache.NewTTLCache[string, *model.Vulnerability](ghsaCacheTTL, ghsaCacheMaxItems),
	}
}

func (c *GHSAClient) headers() map[string]string {
	h := map[string]string{
		"Accept":               "application/vnd.github+json",
		"X-GitHub-Api-Version": "2022-11-28",
	}
	if c.Token != "" {
		h["Authorization"] = "Bearer " + c.Token
	}
	return h
}

// ghsaCWE handles both string ("CWE-79") and object ({"cwe_id":"CWE-79","name":"..."}) shapes.
type ghsaCWE string

func (g *ghsaCWE) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*g = ghsaCWE(s)
		return nil
	}
	var obj struct {
		CWEID string `json:"cwe_id"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		*g = ghsaCWE(obj.CWEID)
		return nil
	}
	return nil
}

// ghsaReference handles both string URL and object ({"url":"..."}) shapes.
type ghsaReference string

func (g *ghsaReference) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*g = ghsaReference(s)
		return nil
	}
	var obj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		*g = ghsaReference(obj.URL)
		return nil
	}
	return nil
}

// ghsaVersion handles null, string ("4.17.21"), or object ({"identifier":"4.17.21"}).
type ghsaVersion string

func (g *ghsaVersion) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		*g = ""
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*g = ghsaVersion(s)
		return nil
	}
	var obj struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(data, &obj); err == nil {
		*g = ghsaVersion(obj.Identifier)
		return nil
	}
	return nil
}

type ghsaCVSSMetric struct {
	Score        float64 `json:"score"`
	VectorString string  `json:"vector_string"`
}

type ghsaAdvisory struct {
	GHSAID         string          `json:"ghsa_id"`
	CVEID          *string         `json:"cve_id"`
	Type           string          `json:"type"`
	HTMLURL        string          `json:"html_url"`
	Summary        string          `json:"summary"`
	Description    string          `json:"description"`
	Severity       string          `json:"severity"`
	PublishedAt    string          `json:"published_at"`
	UpdatedAt      string          `json:"updated_at"`
	WithdrawnAt    *string         `json:"withdrawn_at"`
	CVSS           *ghsaCVSSMetric `json:"cvss"`
	CVSSSeverities *struct {
		CVSSV3 *ghsaCVSSMetric `json:"cvss_v3"`
		CVSSV4 *ghsaCVSSMetric `json:"cvss_v4"`
	} `json:"cvss_severities"`
	CWEs            []ghsaCWE       `json:"cwes"`
	References      []ghsaReference `json:"references"`
	Vulnerabilities []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		VulnerableVersionRange string      `json:"vulnerable_version_range"`
		FirstPatchedVersion    ghsaVersion `json:"first_patched_version"`
	} `json:"vulnerabilities"`
}

// QueryPackage fetches GitHub security advisories affecting a package (and optional version).
func (c *GHSAClient) QueryPackage(ctx context.Context, pkg model.PackageQuery) ([]model.Vulnerability, error) {
	affects := pkg.Name
	if pkg.Version != "" {
		ver := pkg.Version
		if pkg.Ecosystem == model.EcosystemGo {
			ver = model.GoVersionForOSV(ver)
		}
		affects = pkg.Name + "@" + ver
	}

	q := url.Values{}
	q.Set("ecosystem", pkg.Ecosystem.GHSAName())
	q.Set("affects", affects)
	q.Set("per_page", "100")

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/advisories?" + q.Encode()
	var raw []ghsaAdvisory
	if err := doJSON(ctx, c.Client, "ghsa", http.MethodGet, endpoint, nil, c.headers(), &raw); err != nil {
		return nil, err
	}

	out := make([]model.Vulnerability, 0, len(raw))
	for _, adv := range raw {
		v := convertGHSAAdvisory(adv)
		c.cache.Set(strings.ToUpper(v.ID), &v)
		out = append(out, v)
	}
	return out, nil
}

// GetAdvisory retrieves a single advisory by GHSA ID with TTL caching.
func (c *GHSAClient) GetAdvisory(ctx context.Context, ghsaID string) (*model.Vulnerability, error) {
	ghsaID = strings.TrimSpace(ghsaID)
	cacheKey := strings.ToUpper(ghsaID)
	if cached, ok := c.cache.Get(cacheKey); ok {
		cp := *cached
		return &cp, nil
	}

	endpoint := strings.TrimRight(c.BaseURL, "/") + "/advisories/" + url.PathEscape(ghsaID)
	var raw ghsaAdvisory
	if err := doJSON(ctx, c.Client, "ghsa", http.MethodGet, endpoint, nil, c.headers(), &raw); err != nil {
		return nil, err
	}
	v := convertGHSAAdvisory(raw)
	c.cache.Set(cacheKey, &v)
	cp := v
	return &cp, nil
}

// GetByCVE looks up GitHub advisories matching a CVE ID.
func (c *GHSAClient) GetByCVE(ctx context.Context, cveID string) ([]model.Vulnerability, error) {
	cveID = strings.TrimSpace(cveID)
	q := url.Values{}
	q.Set("cve_id", cveID)
	endpoint := strings.TrimRight(c.BaseURL, "/") + "/advisories?" + q.Encode()

	var raw []ghsaAdvisory
	if err := doJSON(ctx, c.Client, "ghsa", http.MethodGet, endpoint, nil, c.headers(), &raw); err != nil {
		return nil, err
	}
	out := make([]model.Vulnerability, 0, len(raw))
	for _, adv := range raw {
		v := convertGHSAAdvisory(adv)
		c.cache.Set(strings.ToUpper(v.ID), &v)
		out = append(out, v)
	}
	return out, nil
}

func convertGHSAAdvisory(adv ghsaAdvisory) model.Vulnerability {
	v := model.Vulnerability{
		ID:        strings.TrimSpace(adv.GHSAID),
		Summary:   strings.TrimSpace(adv.Summary),
		Details:   strings.TrimSpace(adv.Description),
		Severity:  model.NormalizeSeverity(adv.Severity),
		Published: adv.PublishedAt,
		Modified:  adv.UpdatedAt,
		Sources:   []string{"ghsa"},
		IsMalware: strings.EqualFold(adv.Type, "malware"),
	}
	if adv.CVEID != nil && strings.TrimSpace(*adv.CVEID) != "" {
		v.Aliases = append(v.Aliases, strings.TrimSpace(*adv.CVEID))
	}
	if adv.WithdrawnAt != nil {
		v.Withdrawn = *adv.WithdrawnAt
	}

	if adv.CVSSSeverities != nil {
		if adv.CVSSSeverities.CVSSV4 != nil && (adv.CVSSSeverities.CVSSV4.Score > 0 || adv.CVSSSeverities.CVSSV4.VectorString != "") {
			v.CVSS = append(v.CVSS, model.CVSSScore{
				Version:  "4.0",
				Score:    adv.CVSSSeverities.CVSSV4.Score,
				Vector:   adv.CVSSSeverities.CVSSV4.VectorString,
				Severity: model.SeverityFromCVSS(adv.CVSSSeverities.CVSSV4.Score),
				Source:   "ghsa",
			})
		}
		if adv.CVSSSeverities.CVSSV3 != nil && (adv.CVSSSeverities.CVSSV3.Score > 0 || adv.CVSSSeverities.CVSSV3.VectorString != "") {
			v.CVSS = append(v.CVSS, model.CVSSScore{
				Version:  "3.1",
				Score:    adv.CVSSSeverities.CVSSV3.Score,
				Vector:   adv.CVSSSeverities.CVSSV3.VectorString,
				Severity: model.SeverityFromCVSS(adv.CVSSSeverities.CVSSV3.Score),
				Source:   "ghsa",
			})
		}
	}
	if len(v.CVSS) == 0 && adv.CVSS != nil && (adv.CVSS.Score > 0 || adv.CVSS.VectorString != "") {
		ver := "3.1"
		if strings.HasPrefix(adv.CVSS.VectorString, "CVSS:4") {
			ver = "4.0"
		}
		v.CVSS = append(v.CVSS, model.CVSSScore{
			Version:  ver,
			Score:    adv.CVSS.Score,
			Vector:   adv.CVSS.VectorString,
			Severity: model.SeverityFromCVSS(adv.CVSS.Score),
			Source:   "ghsa",
		})
	}

	for _, cwe := range adv.CWEs {
		if s := strings.TrimSpace(string(cwe)); s != "" {
			v.CWEs = append(v.CWEs, s)
		}
	}
	v.CWEs = dedupeStrings(v.CWEs)

	var refs []string
	if adv.HTMLURL != "" {
		refs = append(refs, adv.HTMLURL)
	}
	for _, r := range adv.References {
		if s := strings.TrimSpace(string(r)); s != "" {
			refs = append(refs, s)
		}
	}
	v.References = dedupeStrings(refs)

	var fixed []string
	for _, aff := range adv.Vulnerabilities {
		fpv := strings.TrimSpace(string(aff.FirstPatchedVersion))
		if fpv != "" {
			fixed = append(fixed, fpv)
		}
		eco, _ := model.ParseEcosystem(aff.Package.Ecosystem)
		v.Affected = append(v.Affected, model.AffectedRange{
			Ecosystem: eco,
			Package:   aff.Package.Name,
			RangeExpr: aff.VulnerableVersionRange,
			Fixed:     fpv,
		})
	}
	v.FixedVersions = dedupeStrings(fixed)
	return v
}
