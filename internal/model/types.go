package model

import (
	"fmt"
	"regexp"
	"strings"
)

// Ecosystem represents a supported package ecosystem.
type Ecosystem string

const (
	EcosystemGo         Ecosystem = "go"
	EcosystemPython     Ecosystem = "python"
	EcosystemJava       Ecosystem = "java"
	EcosystemJavaScript Ecosystem = "javascript"
	EcosystemRust       Ecosystem = "rust"
)

// ParseEcosystem normalizes ecosystem names and common aliases.
func ParseEcosystem(s string) (Ecosystem, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "go", "golang":
		return EcosystemGo, nil
	case "python", "py", "pypi", "pip":
		return EcosystemPython, nil
	case "java", "maven", "gradle":
		return EcosystemJava, nil
	case "javascript", "js", "typescript", "ts", "node", "nodejs", "npm":
		return EcosystemJavaScript, nil
	case "rust", "rs", "cargo", "crates", "crates.io":
		return EcosystemRust, nil
	default:
		return "", fmt.Errorf("unsupported ecosystem %q: expected one of go, python, java, javascript, rust", s)
	}
}

// OSVName returns the ecosystem identifier expected by OSV.dev.
func (e Ecosystem) OSVName() string {
	switch e {
	case EcosystemGo:
		return "Go"
	case EcosystemPython:
		return "PyPI"
	case EcosystemJava:
		return "Maven"
	case EcosystemJavaScript:
		return "npm"
	case EcosystemRust:
		return "crates.io"
	default:
		return string(e)
	}
}

// GHSAName returns the ecosystem identifier expected by GitHub Advisory Database.
func (e Ecosystem) GHSAName() string {
	switch e {
	case EcosystemGo:
		return "go"
	case EcosystemPython:
		return "pip"
	case EcosystemJava:
		return "maven"
	case EcosystemJavaScript:
		return "npm"
	case EcosystemRust:
		return "rust"
	default:
		return string(e)
	}
}

// DepsDevName returns the system identifier expected by deps.dev API v3.
func (e Ecosystem) DepsDevName() string {
	switch e {
	case EcosystemGo:
		return "go"
	case EcosystemPython:
		return "pypi"
	case EcosystemJava:
		return "maven"
	case EcosystemJavaScript:
		return "npm"
	case EcosystemRust:
		return "cargo"
	default:
		return string(e)
	}
}

// AllEcosystems returns all supported ecosystems.
func AllEcosystems() []Ecosystem {
	return []Ecosystem{EcosystemGo, EcosystemPython, EcosystemJava, EcosystemJavaScript, EcosystemRust}
}

var pypiNormalizeRE = regexp.MustCompile(`[-_.]+`)

// NormalizePyPIName normalizes a Python package name per PEP 503.
func NormalizePyPIName(name string) string {
	return pypiNormalizeRE.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-")
}

// NormalizePackageName trims and normalizes package names for the target ecosystem.
// For Java, it validates the groupId:artifactId coordinate format.
func NormalizePackageName(eco Ecosystem, name string) (string, error) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" {
		return "", fmt.Errorf("package name must not be empty")
	}
	switch eco {
	case EcosystemPython:
		return NormalizePyPIName(trimmed), nil
	case EcosystemJava:
		parts := strings.Split(trimmed, ":")
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return "", fmt.Errorf("java package %q must be in groupId:artifactId format", name)
		}
		return strings.TrimSpace(parts[0]) + ":" + strings.TrimSpace(parts[1]), nil
	default:
		return trimmed, nil
	}
}

// GoVersionForOSV strips a leading "v" or "go" prefix as required by OSV.dev Go queries.
func GoVersionForOSV(v string) string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "v") && len(v) > 1 && isDigit(v[1]) {
		return v[1:]
	}
	if strings.HasPrefix(v, "go") && len(v) > 2 && isDigit(v[2]) {
		return v[2:]
	}
	return v
}

// GoVersionForSemver ensures a leading "v" for golang.org/x/mod/semver comparisons.
func GoVersionForSemver(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "go") && len(v) > 2 && isDigit(v[2]) {
		return "v" + v[2:]
	}
	if strings.HasPrefix(v, "v") {
		return v
	}
	return "v" + v
}

// GoVersionForDepsDev ensures a leading "v" unless already prefixed with "v" or "go".
func GoVersionForDepsDev(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if strings.HasPrefix(v, "v") || (strings.HasPrefix(v, "go") && len(v) > 2 && isDigit(v[2])) {
		return v
	}
	return "v" + v
}

func isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

// Severity represents a normalized vulnerability severity rating.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
	SeverityUnknown  Severity = "UNKNOWN"
)

// NormalizeSeverity normalizes severity strings from upstream datasources.
func NormalizeSeverity(s string) Severity {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return SeverityCritical
	case "HIGH":
		return SeverityHigh
	case "MEDIUM", "MODERATE":
		return SeverityMedium
	case "LOW":
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// SeverityFromCVSS maps a numeric CVSS base score (0.0-10.0) to a Severity level.
func SeverityFromCVSS(score float64) Severity {
	switch {
	case score >= 9.0:
		return SeverityCritical
	case score >= 7.0:
		return SeverityHigh
	case score >= 4.0:
		return SeverityMedium
	case score > 0.0:
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// Rank returns a numeric ordering rank for severity sorting (higher is more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// PackageQuery identifies a package (and optionally a specific version) to check.
type PackageQuery struct {
	Ecosystem Ecosystem `json:"ecosystem"`
	Name      string    `json:"name"`
	Version   string    `json:"version,omitempty"`
	Direct    *bool     `json:"direct,omitempty"`
}

// Key returns a canonical deduplication key for a package query.
func (p PackageQuery) Key() string {
	return fmt.Sprintf("%s|%s|%s", p.Ecosystem, p.Name, p.Version)
}

// Label returns a human-readable package identifier.
func (p PackageQuery) Label() string {
	if p.Version == "" {
		return p.Name
	}
	return p.Name + "@" + p.Version
}

// CVSSScore holds a CVSS metric from a specific source and version.
type CVSSScore struct {
	Version  string   `json:"version,omitempty"`
	Score    float64  `json:"score,omitempty"`
	Vector   string   `json:"vector,omitempty"`
	Severity Severity `json:"severity,omitempty"`
	Source   string   `json:"source,omitempty"`
}

// KEVInfo contains CISA Known Exploited Vulnerabilities catalog metadata.
type KEVInfo struct {
	InCatalog         bool   `json:"in_catalog"`
	DateAdded         string `json:"date_added,omitempty"`
	DueDate           string `json:"due_date,omitempty"`
	RequiredAction    string `json:"required_action,omitempty"`
	KnownRansomware   string `json:"known_ransomware_campaign_use,omitempty"`
	VulnerabilityName string `json:"vulnerability_name,omitempty"`
	VendorProject     string `json:"vendor_project,omitempty"`
	Product           string `json:"product,omitempty"`
}

// EPSSInfo contains FIRST Exploit Prediction Scoring System metrics.
type EPSSInfo struct {
	Score      float64 `json:"score"`
	Percentile float64 `json:"percentile"`
	Date       string  `json:"date,omitempty"`
}

// AffectedRange describes an affected package version range and optional vulnerable symbols.
type AffectedRange struct {
	Ecosystem    Ecosystem `json:"ecosystem,omitempty"`
	Package      string    `json:"package,omitempty"`
	Introduced   string    `json:"introduced,omitempty"`
	Fixed        string    `json:"fixed,omitempty"`
	LastAffected string    `json:"last_affected,omitempty"`
	RangeExpr    string    `json:"range_expr,omitempty"`
	Symbols      []string  `json:"symbols,omitempty"`
}

// Vulnerability is the unified vulnerability record merged across datasources.
type Vulnerability struct {
	ID            string          `json:"id"`
	Aliases       []string        `json:"aliases,omitempty"`
	Summary       string          `json:"summary,omitempty"`
	Details       string          `json:"details,omitempty"`
	Severity      Severity        `json:"severity"`
	CVSS          []CVSSScore     `json:"cvss,omitempty"`
	MaxCVSS       float64         `json:"max_cvss,omitempty"`
	CWEs          []string        `json:"cwes,omitempty"`
	Published     string          `json:"published,omitempty"`
	Modified      string          `json:"modified,omitempty"`
	Withdrawn     string          `json:"withdrawn,omitempty"`
	Affected      []AffectedRange `json:"affected,omitempty"`
	FixedVersions []string        `json:"fixed_versions,omitempty"`
	References    []string        `json:"references,omitempty"`
	Sources       []string        `json:"sources"`
	KEV           *KEVInfo        `json:"kev,omitempty"`
	EPSS          *EPSSInfo       `json:"epss,omitempty"`
	IsMalware     bool            `json:"is_malware,omitempty"`
}

// SourceStatus reports the outcome of querying a single datasource.
type SourceStatus struct {
	Source    string `json:"source"`
	Status    string `json:"status"` // ok, error, rate_limited, skipped, not_found
	Error     string `json:"error,omitempty"`
	Count     int    `json:"count,omitempty"`
	LatencyMs int64  `json:"latency_ms,omitempty"`
}

// PackageMetadata contains supplementary registry/deps.dev package information.
type PackageMetadata struct {
	LatestVersion string   `json:"latest_version,omitempty"`
	Licenses      []string `json:"licenses,omitempty"`
	Yanked        bool     `json:"yanked,omitempty"`
	YankedReason  string   `json:"yanked_reason,omitempty"`
}

// SeveritySummary aggregates counts across vulnerability severities and risk flags.
type SeveritySummary struct {
	Total     int `json:"total"`
	Critical  int `json:"critical"`
	High      int `json:"high"`
	Medium    int `json:"medium"`
	Low       int `json:"low"`
	Unknown   int `json:"unknown"`
	InCISAKEV int `json:"in_cisa_kev"`
	Malware   int `json:"malware"`
}

// Add incorporates a vulnerability into the summary counts.
func (s *SeveritySummary) Add(v Vulnerability) {
	s.Total++
	switch v.Severity {
	case SeverityCritical:
		s.Critical++
	case SeverityHigh:
		s.High++
	case SeverityMedium:
		s.Medium++
	case SeverityLow:
		s.Low++
	default:
		s.Unknown++
	}
	if v.KEV != nil && v.KEV.InCatalog {
		s.InCISAKEV++
	}
	if v.IsMalware {
		s.Malware++
	}
}

// Merge adds another summary's counts into this one.
func (s *SeveritySummary) Merge(other SeveritySummary) {
	s.Total += other.Total
	s.Critical += other.Critical
	s.High += other.High
	s.Medium += other.Medium
	s.Low += other.Low
	s.Unknown += other.Unknown
	s.InCISAKEV += other.InCISAKEV
	s.Malware += other.Malware
}

// PackageReport summarizes vulnerabilities and metadata for a single package.
type PackageReport struct {
	Package               PackageQuery     `json:"package"`
	Metadata              *PackageMetadata `json:"metadata,omitempty"`
	Vulnerable            bool             `json:"vulnerable"`
	VulnerabilityCount    int              `json:"vulnerability_count"`
	Summary               SeveritySummary  `json:"summary"`
	Vulnerabilities       []Vulnerability  `json:"vulnerabilities,omitempty"`
	RecommendedFixVersion string           `json:"recommended_fix_version,omitempty"`
	Sources               []SourceStatus   `json:"sources"`
	Warnings              []string         `json:"warnings,omitempty"`
}

// BatchReport summarizes results for checking multiple packages.
type BatchReport struct {
	TotalPackages      int             `json:"total_packages"`
	VulnerablePackages int             `json:"vulnerable_packages"`
	Summary            SeveritySummary `json:"summary"`
	Results            []PackageReport `json:"results"`
	Sources            []SourceStatus  `json:"sources"`
}

// ManifestScanReport summarizes results from scanning manifest or lockfile dependencies.
type ManifestScanReport struct {
	FilesScanned       []string        `json:"files_scanned"`
	TotalDependencies  int             `json:"total_dependencies"`
	UnpinnedSkipped    int             `json:"unpinned_skipped,omitempty"`
	VulnerablePackages int             `json:"vulnerable_packages"`
	Summary            SeveritySummary `json:"summary"`
	Results            []PackageReport `json:"results"`
	Warnings           []string        `json:"warnings,omitempty"`
	Sources            []SourceStatus  `json:"sources"`
}

// TransitiveDepFinding links a vulnerable dependency to its shortest path from the root package.
type TransitiveDepFinding struct {
	Package         PackageQuery    `json:"package"`
	Direct          bool            `json:"direct"`
	DependencyPath  []string        `json:"dependency_path"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Summary         SeveritySummary `json:"summary"`
}

// TransitiveReport summarizes vulnerabilities found across a package's dependency graph.
type TransitiveReport struct {
	Root            PackageQuery           `json:"root"`
	TotalNodes      int                    `json:"total_nodes"`
	ScannedNodes    int                    `json:"scanned_nodes"`
	Truncated       bool                   `json:"truncated,omitempty"`
	VulnerableNodes int                    `json:"vulnerable_nodes"`
	Summary         SeveritySummary        `json:"summary"`
	Findings        []TransitiveDepFinding `json:"findings,omitempty"`
	Sources         []SourceStatus         `json:"sources"`
}

// VulnerabilityDetailReport holds detailed merged information for a single vulnerability ID.
type VulnerabilityDetailReport struct {
	QueryID       string         `json:"query_id"`
	Found         bool           `json:"found"`
	Vulnerability *Vulnerability `json:"vulnerability,omitempty"`
	Sources       []SourceStatus `json:"sources"`
}

// DatasourceInfo describes one configured vulnerability or threat-intelligence datasource.
type DatasourceInfo struct {
	Name          string   `json:"name"`
	DisplayName   string   `json:"display_name"`
	URL           string   `json:"url"`
	Role          string   `json:"role"`
	Ecosystems    []string `json:"ecosystems"`
	Authenticated bool     `json:"authenticated"`
	AuthEnvVar    string   `json:"auth_env_var,omitempty"`
	Notes         string   `json:"notes,omitempty"`
}
