package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/google/jsonschema-go/jsonschema"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"vuln-checker-mcp/internal/aggregator"
	"vuln-checker-mcp/internal/manifest"
	"vuln-checker-mcp/internal/model"
)

const (
	ServerName    = "vuln-checker-mcp"
	ServerVersion = "1.0.0"
)

var (
	ecosystemEnum = []any{"go", "python", "java", "javascript", "rust"}
	severityEnum  = []any{"CRITICAL", "HIGH", "MEDIUM", "LOW"}
)

func schemaWithEnums[T any](enums map[string][]any) *jsonschema.Schema {
	schema, err := jsonschema.For[T](nil)
	if err != nil {
		return nil
	}
	for propName, values := range enums {
		if prop, ok := schema.Properties[propName]; ok && prop != nil {
			prop.Enum = values
		}
	}
	return schema
}

// CheckPackageInput defines input parameters for check_package.
type CheckPackageInput struct {
	Ecosystem      string `json:"ecosystem" jsonschema:"Package ecosystem: go, python, java, javascript, or rust (aliases like pypi, maven, npm, ts, golang, cargo, crates.io, rs are accepted)"`
	Name           string `json:"name" jsonschema:"Package name (for Java use groupId:artifactId, e.g. org.apache.logging.log4j:log4j-core)"`
	Version        string `json:"version,omitempty" jsonschema:"Optional exact package version to check (omit to return all known advisories)"`
	IncludeDetails bool   `json:"include_details,omitempty" jsonschema:"Include full advisory descriptions in the response"`
	IncludeNVD     *bool  `json:"include_nvd,omitempty" jsonschema:"Enrich discovered CVEs with NIST NVD API 2.0 (CVSS v2/v3/v4 and CWEs; default true)"`
	MinSeverity    string `json:"min_severity,omitempty" jsonschema:"Filter results to at least this severity: CRITICAL, HIGH, MEDIUM, or LOW"`
}

// PackageItem represents one package entry in check_packages.
type PackageItem struct {
	Ecosystem string `json:"ecosystem" jsonschema:"Package ecosystem: go, python, java, javascript, or rust"`
	Name      string `json:"name" jsonschema:"Package name (for Java use groupId:artifactId)"`
	Version   string `json:"version,omitempty" jsonschema:"Optional exact package version"`
}

// CheckPackagesInput defines input parameters for check_packages.
type CheckPackagesInput struct {
	Packages       []PackageItem `json:"packages" jsonschema:"List of packages to check across vulnerability datasources"`
	IncludeDetails bool          `json:"include_details,omitempty" jsonschema:"Include full advisory descriptions in the response"`
	IncludeNVD     bool          `json:"include_nvd,omitempty" jsonschema:"Enrich discovered CVEs with NIST NVD API 2.0"`
	MinSeverity    string        `json:"min_severity,omitempty" jsonschema:"Filter results to at least this severity: CRITICAL, HIGH, MEDIUM, or LOW"`
}

// ScanManifestInput defines input parameters for scan_manifest.
type ScanManifestInput struct {
	Path           string `json:"path,omitempty" jsonschema:"Absolute or relative path to a manifest/lockfile or project directory to scan"`
	Filename       string `json:"filename,omitempty" jsonschema:"Manifest filename when passing raw content (e.g. go.mod, Cargo.lock, Cargo.toml, requirements.txt, pom.xml, package-lock.json)"`
	Content        string `json:"content,omitempty" jsonschema:"Raw manifest or lockfile contents (alternative to path)"`
	IncludeDev     *bool  `json:"include_dev,omitempty" jsonschema:"Include development/test/optional dependencies (default true)"`
	OnlyVulnerable *bool  `json:"only_vulnerable,omitempty" jsonschema:"Return only vulnerable packages in results while preserving summary totals (default true)"`
	IncludeDetails bool   `json:"include_details,omitempty" jsonschema:"Include full advisory descriptions in the response"`
	IncludeNVD     bool   `json:"include_nvd,omitempty" jsonschema:"Enrich discovered CVEs with NIST NVD API 2.0"`
	MinSeverity    string `json:"min_severity,omitempty" jsonschema:"Filter results to at least this severity: CRITICAL, HIGH, MEDIUM, or LOW"`
}

// GetVulnerabilityInput defines input parameters for get_vulnerability.
type GetVulnerabilityInput struct {
	ID string `json:"id" jsonschema:"Vulnerability identifier such as CVE-2021-44228, GHSA-jfh8-c2jp-5v3q, GO-2023-2102, RUSTSEC-2026-0258, or PYSEC-2023-1"`
}

// CheckTransitiveInput defines input parameters for check_transitive_dependencies.
type CheckTransitiveInput struct {
	Ecosystem      string `json:"ecosystem" jsonschema:"Package ecosystem: go, python, java, javascript, or rust"`
	Name           string `json:"name" jsonschema:"Root package name (for Java use groupId:artifactId)"`
	Version        string `json:"version,omitempty" jsonschema:"Root package version (defaults to latest stable version on deps.dev)"`
	MaxNodes       int    `json:"max_nodes,omitempty" jsonschema:"Maximum number of dependency nodes to scan (default 200, max 500)"`
	IncludeDetails bool   `json:"include_details,omitempty" jsonschema:"Include full advisory descriptions in the response"`
	IncludeNVD     bool   `json:"include_nvd,omitempty" jsonschema:"Enrich discovered CVEs with NIST NVD API 2.0"`
	MinSeverity    string `json:"min_severity,omitempty" jsonschema:"Filter results to at least this severity: CRITICAL, HIGH, MEDIUM, or LOW"`
}

// ListDatasourcesInput defines input parameters for list_datasources.
type ListDatasourcesInput struct{}

// ListDatasourcesOutput wraps the configured datasources list.
type ListDatasourcesOutput struct {
	Datasources []model.DatasourceInfo `json:"datasources"`
}

// New creates and configures the vuln-checker-mcp server with all tools and resources.
func New(agg *aggregator.Aggregator) *mcp.Server {
	server := mcp.NewServer(
		&mcp.Implementation{
			Name:    ServerName,
			Version: ServerVersion,
		},
		nil,
	)

	// 1. check_package
	checkPkgSchema := schemaWithEnums[CheckPackageInput](map[string][]any{
		"ecosystem":    ecosystemEnum,
		"min_severity": severityEnum,
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "check_package",
		Description: "Check a single Go, Python, Java, JavaScript, or Rust package for known vulnerabilities across OSV (including RustSec), GHSA, deps.dev, GoVulnDB, PyPI, npm, crates.io, CISA KEV, FIRST EPSS, and optionally NIST NVD 2.0.",
		InputSchema: checkPkgSchema,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CheckPackageInput) (*mcp.CallToolResult, *model.PackageReport, error) {
		eco, err := model.ParseEcosystem(in.Ecosystem)
		if err != nil {
			return nil, nil, err
		}
		minSev, err := parseOptionalSeverity(in.MinSeverity)
		if err != nil {
			return nil, nil, err
		}
		rep, err := agg.CheckPackage(ctx, model.PackageQuery{
			Ecosystem: eco,
			Name:      in.Name,
			Version:   in.Version,
		}, aggregator.CheckOptions{
			IncludeDetails: in.IncludeDetails,
			IncludeNVD:     boolOrDefault(in.IncludeNVD, true),
			MinSeverity:    minSev,
		})
		if err != nil {
			return nil, nil, err
		}
		return nil, rep, nil
	})

	// 2. check_packages
	checkPkgsSchema := schemaWithEnums[CheckPackagesInput](map[string][]any{
		"min_severity": severityEnum,
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "check_packages",
		Description: "Batch-check multiple Go, Python, Java, JavaScript, and Rust packages using batch endpoints (OSV querybatch including RustSec, npm bulk, cached GoVulnDB, CISA KEV, FIRST EPSS).",
		InputSchema: checkPkgsSchema,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CheckPackagesInput) (*mcp.CallToolResult, *model.BatchReport, error) {
		if len(in.Packages) == 0 {
			return nil, nil, fmt.Errorf("packages list must not be empty")
		}
		minSev, err := parseOptionalSeverity(in.MinSeverity)
		if err != nil {
			return nil, nil, err
		}
		queries := make([]model.PackageQuery, 0, len(in.Packages))
		for i, item := range in.Packages {
			eco, eerr := model.ParseEcosystem(item.Ecosystem)
			if eerr != nil {
				return nil, nil, fmt.Errorf("packages[%d]: %w", i, eerr)
			}
			queries = append(queries, model.PackageQuery{
				Ecosystem: eco,
				Name:      item.Name,
				Version:   item.Version,
			})
		}
		rep, err := agg.CheckPackages(ctx, queries, aggregator.CheckOptions{
			IncludeDetails: in.IncludeDetails,
			IncludeNVD:     in.IncludeNVD,
			MinSeverity:    minSev,
		})
		if err != nil {
			return nil, nil, err
		}
		return nil, rep, nil
	})

	// 3. scan_manifest
	scanSchema := schemaWithEnums[ScanManifestInput](map[string][]any{
		"min_severity": severityEnum,
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "scan_manifest",
		Description: "Scan a manifest/lockfile or project directory (go.mod, Cargo.toml, Cargo.lock, requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock, uv.lock, pom.xml, build.gradle(.kts), package.json, package-lock.json, yarn.lock, pnpm-lock.yaml) for vulnerabilities.",
		InputSchema: scanSchema,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ScanManifestInput) (*mcp.CallToolResult, *model.ManifestScanReport, error) {
		minSev, err := parseOptionalSeverity(in.MinSeverity)
		if err != nil {
			return nil, nil, err
		}
		opts := manifest.Options{IncludeDev: boolOrDefault(in.IncludeDev, true)}
		var parsed *manifest.ParseResult
		switch {
		case strings.TrimSpace(in.Path) != "":
			parsed, err = manifest.ParsePath(strings.TrimSpace(in.Path), opts)
		case strings.TrimSpace(in.Content) != "":
			if strings.TrimSpace(in.Filename) == "" {
				return nil, nil, fmt.Errorf("filename is required when scanning raw content")
			}
			parsed, err = manifest.ParseContent(in.Filename, []byte(in.Content), opts)
		default:
			return nil, nil, fmt.Errorf("either path or content+filename must be provided")
		}
		if err != nil {
			return nil, nil, err
		}

		batch, err := agg.CheckPackages(ctx, parsed.Dependencies, aggregator.CheckOptions{
			IncludeDetails: in.IncludeDetails,
			IncludeNVD:     in.IncludeNVD,
			MinSeverity:    minSev,
		})
		if err != nil {
			return nil, nil, err
		}
		results := batch.Results
		if boolOrDefault(in.OnlyVulnerable, true) {
			filtered := make([]model.PackageReport, 0, batch.VulnerablePackages)
			for _, r := range batch.Results {
				if r.Vulnerable {
					filtered = append(filtered, r)
				}
			}
			results = filtered
		}
		rep := &model.ManifestScanReport{
			FilesScanned:       parsed.FilesScanned,
			TotalDependencies:  len(parsed.Dependencies),
			UnpinnedSkipped:    parsed.UnpinnedSkipped,
			VulnerablePackages: batch.VulnerablePackages,
			Summary:            batch.Summary,
			Results:            results,
			Warnings:           parsed.Warnings,
			Sources:            batch.Sources,
		}
		return nil, rep, nil
	})

	// 4. get_vulnerability
	mcp.AddTool(server, &mcp.Tool{
		Name:        "get_vulnerability",
		Description: "Fetch detailed, cross-referenced vulnerability data for a CVE, GHSA, GO, RUSTSEC, PYSEC, or OSV ID across OSV, GHSA, NIST NVD 2.0, GoVulnDB, CISA KEV, and FIRST EPSS.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in GetVulnerabilityInput) (*mcp.CallToolResult, *model.VulnerabilityDetailReport, error) {
		rep, err := agg.GetVulnerability(ctx, in.ID)
		if err != nil {
			return nil, nil, err
		}
		return nil, rep, nil
	})

	// 5. check_transitive_dependencies
	transSchema := schemaWithEnums[CheckTransitiveInput](map[string][]any{
		"ecosystem":    ecosystemEnum,
		"min_severity": severityEnum,
	})
	mcp.AddTool(server, &mcp.Tool{
		Name:        "check_transitive_dependencies",
		Description: "Resolve a package's transitive dependency tree using deps.dev and report vulnerable direct and transitive dependencies with their shortest dependency chains.",
		InputSchema: transSchema,
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CheckTransitiveInput) (*mcp.CallToolResult, *model.TransitiveReport, error) {
		eco, err := model.ParseEcosystem(in.Ecosystem)
		if err != nil {
			return nil, nil, err
		}
		minSev, err := parseOptionalSeverity(in.MinSeverity)
		if err != nil {
			return nil, nil, err
		}
		rep, err := agg.CheckTransitiveDependencies(ctx, model.PackageQuery{
			Ecosystem: eco,
			Name:      in.Name,
			Version:   in.Version,
		}, aggregator.TransitiveOptions{
			CheckOptions: aggregator.CheckOptions{
				IncludeDetails: in.IncludeDetails,
				IncludeNVD:     in.IncludeNVD,
				MinSeverity:    minSev,
			},
			MaxNodes: in.MaxNodes,
		})
		if err != nil {
			return nil, nil, err
		}
		return nil, rep, nil
	})

	// 6. list_datasources
	mcp.AddTool(server, &mcp.Tool{
		Name:        "list_datasources",
		Description: "List all configured vulnerability, advisory, registry, and threat-intelligence datasources along with authentication status.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in ListDatasourcesInput) (*mcp.CallToolResult, ListDatasourcesOutput, error) {
		return nil, ListDatasourcesOutput{Datasources: agg.ListDatasources()}, nil
	})

	// Resource: vuln://datasources
	server.AddResource(&mcp.Resource{
		URI:         "vuln://datasources",
		Name:        "datasources",
		Title:       "Configured Vulnerability Datasources",
		Description: "JSON description of all 10 vulnerability, registry, and threat-intelligence datasources and their auth status.",
		MIMEType:    "application/json",
	}, func(ctx context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
		b, err := json.MarshalIndent(agg.ListDatasources(), "", "  ")
		if err != nil {
			return nil, err
		}
		return &mcp.ReadResourceResult{
			Contents: []*mcp.ResourceContents{{
				URI:      "vuln://datasources",
				MIMEType: "application/json",
				Text:     string(b),
			}},
		}, nil
	})

	return server
}

func boolOrDefault(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

func parseOptionalSeverity(s string) (model.Severity, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return "", nil
	}
	sev := model.NormalizeSeverity(trimmed)
	if sev == model.SeverityUnknown {
		return "", fmt.Errorf("invalid min_severity %q: expected CRITICAL, HIGH, MEDIUM, or LOW", s)
	}
	return sev, nil
}
