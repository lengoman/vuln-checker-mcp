package aggregator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"vuln-checker-mcp/internal/datasource"
	"vuln-checker-mcp/internal/model"
)

const (
	defaultMaxTransitiveNodes = 200
	hardMaxTransitiveNodes    = 500
	largeBatchThreshold       = 25
	nvdCapUnauth              = 5
	nvdCapAuth                = 30
	batchWorkers              = 6
)

// CheckOptions controls optional enrichment and filtering behavior.
type CheckOptions struct {
	IncludeDetails bool
	IncludeNVD     bool
	MinSeverity    model.Severity
}

// TransitiveOptions controls dependency graph resolution and scanning.
type TransitiveOptions struct {
	CheckOptions
	MaxNodes int
}

// Aggregator orchestrates all vulnerability, advisory, registry, and threat-intel datasources.
type Aggregator struct {
	OSV      *datasource.OSVClient
	GHSA     *datasource.GHSAClient
	NVD      *datasource.NVDClient
	KEV      *datasource.KEVClient
	EPSS     *datasource.EPSSClient
	DepsDev  *datasource.DepsDevClient
	GoVulnDB *datasource.GoVulnDBClient
	PyPI     *datasource.PyPIClient
	NPM      *datasource.NPMClient
	CratesIO *datasource.CratesIOClient
}

// New constructs an Aggregator with all 10 datasources configured.
func New(timeout time.Duration, nvdAPIKey, githubToken string) *Aggregator {
	client := datasource.NewHTTPClient(timeout)
	return &Aggregator{
		OSV:      datasource.NewOSVClient(client),
		GHSA:     datasource.NewGHSAClient(client, githubToken),
		NVD:      datasource.NewNVDClient(client, nvdAPIKey),
		KEV:      datasource.NewKEVClient(client),
		EPSS:     datasource.NewEPSSClient(client),
		DepsDev:  datasource.NewDepsDevClient(client),
		GoVulnDB: datasource.NewGoVulnDBClient(client),
		PyPI:     datasource.NewPyPIClient(client),
		NPM:      datasource.NewNPMClient(client),
		CratesIO: datasource.NewCratesIOClient(client),
	}
}

// ListDatasources returns metadata and auth status for all configured datasources.
func (a *Aggregator) ListDatasources() []model.DatasourceInfo {
	hasNVDKey := a.NVD != nil && a.NVD.APIKey != ""
	hasGHToken := a.GHSA != nil && a.GHSA.Token != ""
	return []model.DatasourceInfo{
		{
			Name:        "osv",
			DisplayName: "OSV.dev",
			URL:         "https://api.osv.dev",
			Role:        "primary",
			Ecosystems:  []string{"go", "python", "java", "javascript", "rust"},
			Notes:       "Aggregates Go, PySEC, RustSec (RUSTSEC-*), GHSA, Maven, npm, and CVE advisories with batch querying.",
		},
		{
			Name:          "ghsa",
			DisplayName:   "GitHub Advisory Database",
			URL:           "https://api.github.com/advisories",
			Role:          "primary",
			Ecosystems:    []string{"go", "python", "java", "javascript", "rust"},
			Authenticated: hasGHToken,
			AuthEnvVar:    "GITHUB_TOKEN",
			Notes:         "Reviewed and malware advisories; 60 req/hr unauthenticated, 5000 req/hr with GITHUB_TOKEN.",
		},
		{
			Name:          "nvd",
			DisplayName:   "NIST National Vulnerability Database (API 2.0)",
			URL:           "https://services.nvd.nist.gov/rest/json/cves/2.0",
			Role:          "enrichment",
			Ecosystems:    []string{"go", "python", "java", "javascript", "rust"},
			Authenticated: hasNVDKey,
			AuthEnvVar:    "NVD_API_KEY",
			Notes:         "Official CVE records, CVSS v2/v3.0/v3.1/v4.0 metrics, and CWEs. 5 req/30s unauthenticated, 50 req/30s with NVD_API_KEY.",
		},
		{
			Name:        "cisa_kev",
			DisplayName: "CISA Known Exploited Vulnerabilities",
			URL:         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
			Role:        "threat_intel",
			Ecosystems:  []string{"go", "python", "java", "javascript", "rust"},
			Notes:       "Identifies actively exploited CVEs and known ransomware campaign usage (cached 6h).",
		},
		{
			Name:        "epss",
			DisplayName: "FIRST EPSS",
			URL:         "https://api.first.org/data/v1/epss",
			Role:        "threat_intel",
			Ecosystems:  []string{"go", "python", "java", "javascript", "rust"},
			Notes:       "30-day exploitation probability score and percentile (cached 6h).",
		},
		{
			Name:        "deps_dev",
			DisplayName: "Google Open Source Insights (deps.dev v3)",
			URL:         "https://api.deps.dev/v3",
			Role:        "primary_and_graph",
			Ecosystems:  []string{"go", "python", "java", "javascript", "rust"},
			Notes:       "Provides advisories, licenses, latest default version, and resolved transitive dependency graphs.",
		},
		{
			Name:        "govulndb",
			DisplayName: "Go Vulnerability Database",
			URL:         "https://vuln.go.dev",
			Role:        "ecosystem_official",
			Ecosystems:  []string{"go"},
			Notes:       "Official Go module and stdlib vulnerability database with affected symbol lists.",
		},
		{
			Name:        "pypi",
			DisplayName: "PyPI JSON API",
			URL:         "https://pypi.org/pypi",
			Role:        "ecosystem_official",
			Ecosystems:  []string{"python"},
			Notes:       "Official Python package advisories plus yanked release status and latest version.",
		},
		{
			Name:        "npm",
			DisplayName: "npm Bulk Security Advisory API",
			URL:         "https://registry.npmjs.org/-/npm/v1/security/advisories/bulk",
			Role:        "ecosystem_official",
			Ecosystems:  []string{"javascript"},
			Notes:       "Official npm registry bulk advisory endpoint for pinned JavaScript/TypeScript packages.",
		},
		{
			Name:        "crates_io",
			DisplayName: "crates.io Registry API",
			URL:         "https://crates.io/api/v1/crates",
			Role:        "ecosystem_official",
			Ecosystems:  []string{"rust"},
			Notes:       "Official Rust crate registry metadata: yanked release detection, license, and latest stable version (1 req/s rate limit).",
		},
	}
}

// CheckPackage checks a single package across all applicable primary, ecosystem, and enrichment sources.
func (a *Aggregator) CheckPackage(ctx context.Context, pkg model.PackageQuery, opts CheckOptions) (*model.PackageReport, error) {
	normName, err := model.NormalizePackageName(pkg.Ecosystem, pkg.Name)
	if err != nil {
		return nil, err
	}
	pkg.Name = normName
	pkg.Version = strings.TrimSpace(pkg.Version)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		findings []model.Vulnerability
		statuses []model.SourceStatus
		warnings []string
		meta     *model.PackageMetadata
	)

	addStatus := func(st model.SourceStatus) {
		mu.Lock()
		statuses = append(statuses, st)
		mu.Unlock()
	}
	addVulns := func(vs []model.Vulnerability) {
		if len(vs) == 0 {
			return
		}
		mu.Lock()
		findings = append(findings, vs...)
		mu.Unlock()
	}
	mergeMeta := func(m *model.PackageMetadata) {
		if m == nil {
			return
		}
		mu.Lock()
		if meta == nil {
			cp := *m
			meta = &cp
		} else {
			if meta.LatestVersion == "" && m.LatestVersion != "" {
				meta.LatestVersion = m.LatestVersion
			}
			if len(m.Licenses) > 0 {
				meta.Licenses = dedupeSorted(append(meta.Licenses, m.Licenses...))
			}
			if m.Yanked {
				meta.Yanked = true
				if meta.YankedReason == "" {
					meta.YankedReason = m.YankedReason
				}
			}
		}
		mu.Unlock()
	}

	// OSV.dev
	if a.OSV != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			vs, err := a.OSV.QueryPackage(ctx, pkg)
			st := datasource.StatusFromError("osv", err, time.Since(start))
			st.Count = len(vs)
			addStatus(st)
			addVulns(vs)
		}()
	}

	// GitHub Advisory Database
	if a.GHSA != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			vs, err := a.GHSA.QueryPackage(ctx, pkg)
			st := datasource.StatusFromError("ghsa", err, time.Since(start))
			st.Count = len(vs)
			addStatus(st)
			addVulns(vs)
		}()
	}

	// deps.dev (advisories + licenses + latest version)
	if a.DepsDev != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			res, err := a.DepsDev.GetVersion(ctx, pkg)
			st := datasource.StatusFromError("deps_dev", err, time.Since(start))
			if res != nil {
				st.Count = len(res.Vulnerabilities)
				addVulns(res.Vulnerabilities)
				mergeMeta(res.Metadata)
			}
			// Fetch default latest version if missing.
			if pkg.Version != "" && (res == nil || res.Metadata == nil || res.Metadata.LatestVersion == "") {
				if latest, lerr := a.DepsDev.GetLatestVersion(ctx, pkg.Ecosystem, pkg.Name); lerr == nil && latest != "" {
					mergeMeta(&model.PackageMetadata{LatestVersion: latest})
				}
			}
			addStatus(st)
		}()
	}

	// Ecosystem-specific official sources.
	switch pkg.Ecosystem {
	case model.EcosystemGo:
		if a.GoVulnDB != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				vs, err := a.GoVulnDB.QueryPackage(ctx, pkg)
				st := datasource.StatusFromError("govulndb", err, time.Since(start))
				st.Count = len(vs)
				addStatus(st)
				addVulns(vs)
			}()
		}
	case model.EcosystemPython:
		if a.PyPI != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				res, err := a.PyPI.QueryPackage(ctx, pkg)
				st := datasource.StatusFromError("pypi", err, time.Since(start))
				if res != nil {
					st.Count = len(res.Vulnerabilities)
					addVulns(res.Vulnerabilities)
					mergeMeta(res.Metadata)
				}
				addStatus(st)
			}()
		}
	case model.EcosystemJavaScript:
		if a.NPM != nil && pkg.Version != "" {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				bulk, err := a.NPM.QueryBatch(ctx, []model.PackageQuery{pkg})
				vs := bulk[pkg.Name]
				st := datasource.StatusFromError("npm", err, time.Since(start))
				st.Count = len(vs)
				addStatus(st)
				addVulns(vs)
			}()
		}
	case model.EcosystemRust:
		if a.CratesIO != nil {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				res, err := a.CratesIO.QueryPackage(ctx, pkg)
				st := datasource.StatusFromError("crates_io", err, time.Since(start))
				if res != nil {
					mergeMeta(res.Metadata)
				}
				addStatus(st)
			}()
		}
	}

	wg.Wait()

	if meta != nil && meta.Yanked {
		warnings = append(warnings, "package version is yanked in the upstream registry")
	}

	merged := mergeVulnerabilities(findings)
	enrichStatuses, enrichWarnings := a.enrichVulnerabilities(ctx, merged, opts.IncludeNVD)
	statuses = append(statuses, enrichStatuses...)
	warnings = append(warnings, enrichWarnings...)

	merged = finalizeVulnerabilities(merged, opts)
	report := buildPackageReport(pkg, meta, merged, statuses, warnings)
	return &report, nil
}

// CheckPackages checks multiple packages using batch endpoints where available.
func (a *Aggregator) CheckPackages(ctx context.Context, pkgs []model.PackageQuery, opts CheckOptions) (*model.BatchReport, error) {
	// Normalize and deduplicate input packages preserving order.
	seen := make(map[string]struct{}, len(pkgs))
	unique := make([]model.PackageQuery, 0, len(pkgs))
	for _, p := range pkgs {
		normName, err := model.NormalizePackageName(p.Ecosystem, p.Name)
		if err != nil {
			return nil, err
		}
		p.Name = normName
		p.Version = strings.TrimSpace(p.Version)
		k := p.Key()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		unique = append(unique, p)
	}

	findingsByPkg := make([][]model.Vulnerability, len(unique))
	metaByPkg := make([]*model.PackageMetadata, len(unique))
	var (
		mu       sync.Mutex
		statuses []model.SourceStatus
	)

	addStatus := func(st model.SourceStatus) {
		mu.Lock()
		statuses = append(statuses, st)
		mu.Unlock()
	}

	var wg sync.WaitGroup

	// 1. OSV batch query for all packages.
	if a.OSV != nil && len(unique) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			batch, err := a.OSV.QueryBatch(ctx, unique)
			st := datasource.StatusFromError("osv", err, time.Since(start))
			count := 0
			if err == nil {
				mu.Lock()
				for i, vs := range batch {
					if len(vs) > 0 {
						findingsByPkg[i] = append(findingsByPkg[i], vs...)
						count += len(vs)
					}
				}
				mu.Unlock()
			}
			st.Count = count
			addStatus(st)
		}()
	}

	// 2. npm bulk advisory query for all JavaScript packages with versions.
	jsIdxs := make([]int, 0)
	jsPkgs := make([]model.PackageQuery, 0)
	for i, p := range unique {
		if p.Ecosystem == model.EcosystemJavaScript && p.Version != "" {
			jsIdxs = append(jsIdxs, i)
			jsPkgs = append(jsPkgs, p)
		}
	}
	if a.NPM != nil && len(jsPkgs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			bulk, err := a.NPM.QueryBatch(ctx, jsPkgs)
			st := datasource.StatusFromError("npm", err, time.Since(start))
			count := 0
			if err == nil {
				mu.Lock()
				for _, idx := range jsIdxs {
					vs := bulk[unique[idx].Name]
					if len(vs) > 0 {
						findingsByPkg[idx] = append(findingsByPkg[idx], vs...)
						count += len(vs)
					}
				}
				mu.Unlock()
			}
			st.Count = count
			addStatus(st)
		}()
	}

	// 3. GoVulnDB local cached index lookup for Go packages.
	goIdxs := make([]int, 0)
	for i, p := range unique {
		if p.Ecosystem == model.EcosystemGo {
			goIdxs = append(goIdxs, i)
		}
	}
	if a.GoVulnDB != nil && len(goIdxs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			var (
				firstErr error
				errMu    sync.Mutex
				count    int
				poolWG   sync.WaitGroup
			)
			sem := make(chan struct{}, batchWorkers)
			for _, idx := range goIdxs {
				poolWG.Add(1)
				go func(i int) {
					defer poolWG.Done()
					select {
					case sem <- struct{}{}:
					case <-ctx.Done():
						return
					}
					defer func() { <-sem }()

					vs, err := a.GoVulnDB.QueryPackage(ctx, unique[i])
					if err != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						errMu.Unlock()
						return
					}
					if len(vs) > 0 {
						mu.Lock()
						findingsByPkg[i] = append(findingsByPkg[i], vs...)
						count += len(vs)
						mu.Unlock()
					}
				}(idx)
			}
			poolWG.Wait()
			st := datasource.StatusFromError("govulndb", firstErr, time.Since(start))
			st.Count = count
			addStatus(st)
		}()
	}

	// 4. PyPI per-package lookup with bounded concurrency.
	pyIdxs := make([]int, 0)
	for i, p := range unique {
		if p.Ecosystem == model.EcosystemPython {
			pyIdxs = append(pyIdxs, i)
		}
	}
	if a.PyPI != nil && len(pyIdxs) > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			var (
				firstErr error
				errMu    sync.Mutex
				count    int
				poolWG   sync.WaitGroup
			)
			sem := make(chan struct{}, batchWorkers)
			for _, idx := range pyIdxs {
				poolWG.Add(1)
				go func(i int) {
					defer poolWG.Done()
					select {
					case sem <- struct{}{}:
					case <-ctx.Done():
						return
					}
					defer func() { <-sem }()

					res, err := a.PyPI.QueryPackage(ctx, unique[i])
					if err != nil {
						errMu.Lock()
						if firstErr == nil {
							firstErr = err
						}
						errMu.Unlock()
						return
					}
					if res != nil {
						mu.Lock()
						if len(res.Vulnerabilities) > 0 {
							findingsByPkg[i] = append(findingsByPkg[i], res.Vulnerabilities...)
							count += len(res.Vulnerabilities)
						}
						metaByPkg[i] = res.Metadata
						mu.Unlock()
					}
				}(idx)
			}
			poolWG.Wait()
			st := datasource.StatusFromError("pypi", firstErr, time.Since(start))
			st.Count = count
			addStatus(st)
		}()
	}

	// 5. Direct GHSA and deps.dev lookups only for small batches or authenticated GHSA.
	hasGHToken := a.GHSA != nil && a.GHSA.Token != ""
	if a.GHSA != nil && len(unique) > 0 {
		if len(unique) <= largeBatchThreshold || hasGHToken {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				var (
					firstErr error
					errMu    sync.Mutex
					count    int
					poolWG   sync.WaitGroup
				)
				sem := make(chan struct{}, batchWorkers)
				for i := range unique {
					poolWG.Add(1)
					go func(idx int) {
						defer poolWG.Done()
						select {
						case sem <- struct{}{}:
						case <-ctx.Done():
							return
						}
						defer func() { <-sem }()

						vs, err := a.GHSA.QueryPackage(ctx, unique[idx])
						if err != nil {
							errMu.Lock()
							if firstErr == nil {
								firstErr = err
							}
							errMu.Unlock()
							return
						}
						if len(vs) > 0 {
							mu.Lock()
							findingsByPkg[idx] = append(findingsByPkg[idx], vs...)
							count += len(vs)
							mu.Unlock()
						}
					}(i)
				}
				poolWG.Wait()
				st := datasource.StatusFromError("ghsa", firstErr, time.Since(start))
				st.Count = count
				addStatus(st)
			}()
		} else {
			addStatus(model.SourceStatus{
				Source: "ghsa",
				Status: "skipped",
				Error:  fmt.Sprintf("skipped direct per-package GHSA queries for %d packages without GITHUB_TOKEN (OSV already mirrors GHSA)", len(unique)),
			})
		}
	}

	if a.DepsDev != nil && len(unique) > 0 {
		if len(unique) <= largeBatchThreshold {
			wg.Add(1)
			go func() {
				defer wg.Done()
				start := time.Now()
				var (
					firstErr error
					errMu    sync.Mutex
					count    int
					poolWG   sync.WaitGroup
				)
				sem := make(chan struct{}, batchWorkers)
				for i := range unique {
					poolWG.Add(1)
					go func(idx int) {
						defer poolWG.Done()
						select {
						case sem <- struct{}{}:
						case <-ctx.Done():
							return
						}
						defer func() { <-sem }()

						res, err := a.DepsDev.GetVersion(ctx, unique[idx])
						if err != nil {
							errMu.Lock()
							if firstErr == nil {
								firstErr = err
							}
							errMu.Unlock()
							return
						}
						if res != nil {
							mu.Lock()
							if len(res.Vulnerabilities) > 0 {
								findingsByPkg[idx] = append(findingsByPkg[idx], res.Vulnerabilities...)
								count += len(res.Vulnerabilities)
							}
							if metaByPkg[idx] == nil {
								metaByPkg[idx] = res.Metadata
							} else if res.Metadata != nil {
								metaByPkg[idx].Licenses = dedupeSorted(append(metaByPkg[idx].Licenses, res.Metadata.Licenses...))
								if metaByPkg[idx].LatestVersion == "" {
									metaByPkg[idx].LatestVersion = res.Metadata.LatestVersion
								}
							}
							mu.Unlock()
						}
					}(i)
				}
				poolWG.Wait()
				st := datasource.StatusFromError("deps_dev", firstErr, time.Since(start))
				st.Count = count
				addStatus(st)
			}()
		} else {
			addStatus(model.SourceStatus{
				Source: "deps_dev",
				Status: "skipped",
				Error:  fmt.Sprintf("skipped per-package deps.dev queries for batch of %d packages (use check_package for full metadata)", len(unique)),
			})
		}
	}

	hasRust := false
	for _, p := range unique {
		if p.Ecosystem == model.EcosystemRust {
			hasRust = true
			break
		}
	}
	if a.CratesIO != nil && hasRust {
		addStatus(model.SourceStatus{
			Source: "crates_io",
			Status: "skipped",
			Error:  "skipped per-package crates.io metadata queries in batch mode to respect 1 req/s limit (use check_package for yanked status)",
		})
	}

	wg.Wait()

	// Merge vulnerabilities per package, then enrich all CVEs in one batched pass.
	mergedByPkg := make([][]model.Vulnerability, len(unique))
	allVulnsPtrs := make([]*model.Vulnerability, 0)
	for i := range unique {
		mergedByPkg[i] = mergeVulnerabilities(findingsByPkg[i])
		for j := range mergedByPkg[i] {
			allVulnsPtrs = append(allVulnsPtrs, &mergedByPkg[i][j])
		}
	}

	enrichStatuses, enrichWarnings := a.enrichVulnerabilityPointers(ctx, allVulnsPtrs, opts.IncludeNVD)
	statuses = append(statuses, enrichStatuses...)

	report := &model.BatchReport{
		TotalPackages: len(unique),
		Results:       make([]model.PackageReport, 0, len(unique)),
		Sources:       statuses,
	}

	for i, pkg := range unique {
		final := finalizeVulnerabilities(mergedByPkg[i], opts)
		pkgReport := buildPackageReport(pkg, metaByPkg[i], final, nil, enrichWarnings)
		if pkgReport.Vulnerable {
			report.VulnerablePackages++
		}
		report.Summary.Merge(pkgReport.Summary)
		report.Results = append(report.Results, pkgReport)
	}

	// Sort vulnerable packages first, then by highest severity / KEV count / name.
	sort.SliceStable(report.Results, func(i, j int) bool {
		ri, rj := report.Results[i], report.Results[j]
		if ri.Vulnerable != rj.Vulnerable {
			return ri.Vulnerable
		}
		if ri.Summary.InCISAKEV != rj.Summary.InCISAKEV {
			return ri.Summary.InCISAKEV > rj.Summary.InCISAKEV
		}
		if ri.Summary.Critical != rj.Summary.Critical {
			return ri.Summary.Critical > rj.Summary.Critical
		}
		if ri.Summary.High != rj.Summary.High {
			return ri.Summary.High > rj.Summary.High
		}
		return ri.Package.Label() < rj.Package.Label()
	})

	return report, nil
}

// GetVulnerability retrieves unified details for a single CVE, GHSA, GO, PYSEC, or OSV ID.
func (a *Aggregator) GetVulnerability(ctx context.Context, rawID string) (*model.VulnerabilityDetailReport, error) {
	id := strings.TrimSpace(rawID)
	if id == "" {
		return nil, fmt.Errorf("vulnerability id must not be empty")
	}
	upper := strings.ToUpper(id)

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		findings []model.Vulnerability
		statuses []model.SourceStatus
		queried  = make(map[string]bool)
	)

	addStatus := func(st model.SourceStatus) {
		mu.Lock()
		statuses = append(statuses, st)
		mu.Unlock()
	}
	addVuln := func(v *model.Vulnerability) {
		if v == nil {
			return
		}
		mu.Lock()
		findings = append(findings, *v)
		mu.Unlock()
	}

	// Phase 1: Query matching sources directly.
	if a.OSV != nil {
		queried["osv:"+upper] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			v, err := a.OSV.GetVulnerability(ctx, id)
			st := datasource.StatusFromError("osv", err, time.Since(start))
			if v != nil {
				st.Count = 1
			}
			addStatus(st)
			addVuln(v)
		}()
	}

	if a.GHSA != nil && strings.HasPrefix(upper, "GHSA-") {
		queried["ghsa:"+upper] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			v, err := a.GHSA.GetAdvisory(ctx, id)
			st := datasource.StatusFromError("ghsa", err, time.Since(start))
			if v != nil {
				st.Count = 1
			}
			addStatus(st)
			addVuln(v)
		}()
	} else if a.GHSA != nil && strings.HasPrefix(upper, "CVE-") {
		queried["ghsa:"+upper] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			vs, err := a.GHSA.GetByCVE(ctx, upper)
			st := datasource.StatusFromError("ghsa", err, time.Since(start))
			st.Count = len(vs)
			addStatus(st)
			mu.Lock()
			findings = append(findings, vs...)
			mu.Unlock()
		}()
	}

	if a.NVD != nil && strings.HasPrefix(upper, "CVE-") {
		queried["nvd:"+upper] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			v, err := a.NVD.GetCVE(ctx, upper)
			st := datasource.StatusFromError("nvd", err, time.Since(start))
			if v != nil {
				st.Count = 1
			}
			addStatus(st)
			addVuln(v)
		}()
	}

	if a.GoVulnDB != nil && strings.HasPrefix(upper, "GO-") {
		queried["govulndb:"+upper] = true
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			v, err := a.GoVulnDB.GetVulnerability(ctx, upper)
			st := datasource.StatusFromError("govulndb", err, time.Since(start))
			if v != nil {
				st.Count = 1
			}
			addStatus(st)
			addVuln(v)
		}()
	}

	wg.Wait()

	// Phase 2: Follow newly discovered CVE / GHSA / GO aliases.
	discovered := collectAllIDs(findings)
	for _, alias := range discovered {
		aliasUpper := strings.ToUpper(alias)
		if a.NVD != nil && strings.HasPrefix(aliasUpper, "CVE-") && !queried["nvd:"+aliasUpper] {
			queried["nvd:"+aliasUpper] = true
			wg.Add(1)
			go func(cve string) {
				defer wg.Done()
				start := time.Now()
				v, err := a.NVD.GetCVE(ctx, cve)
				st := datasource.StatusFromError("nvd", err, time.Since(start))
				if v != nil {
					st.Count = 1
				}
				addStatus(st)
				addVuln(v)
			}(aliasUpper)
		}
		if a.GHSA != nil && strings.HasPrefix(aliasUpper, "GHSA-") && !queried["ghsa:"+aliasUpper] {
			queried["ghsa:"+aliasUpper] = true
			wg.Add(1)
			go func(ghsa string) {
				defer wg.Done()
				start := time.Now()
				v, err := a.GHSA.GetAdvisory(ctx, ghsa)
				st := datasource.StatusFromError("ghsa", err, time.Since(start))
				if v != nil {
					st.Count = 1
				}
				addStatus(st)
				addVuln(v)
			}(alias)
		}
		if a.GoVulnDB != nil && strings.HasPrefix(aliasUpper, "GO-") && !queried["govulndb:"+aliasUpper] {
			queried["govulndb:"+aliasUpper] = true
			wg.Add(1)
			go func(goID string) {
				defer wg.Done()
				start := time.Now()
				v, err := a.GoVulnDB.GetVulnerability(ctx, goID)
				st := datasource.StatusFromError("govulndb", err, time.Since(start))
				if v != nil {
					st.Count = 1
				}
				addStatus(st)
				addVuln(v)
			}(aliasUpper)
		}
	}
	wg.Wait()

	merged := mergeVulnerabilities(findings)
	report := &model.VulnerabilityDetailReport{
		QueryID: id,
		Found:   len(merged) > 0,
		Sources: statuses,
	}
	if len(merged) == 0 {
		return report, nil
	}

	// Enrich with KEV and EPSS (NVD already fetched above).
	enrichStatuses, _ := a.enrichVulnerabilities(ctx, merged, false)
	report.Sources = append(report.Sources, enrichStatuses...)
	final := finalizeVulnerabilities(merged, CheckOptions{IncludeDetails: true})
	report.Vulnerability = &final[0]
	return report, nil
}

// CheckTransitiveDependencies resolves a package's dependency graph via deps.dev and scans nodes.
func (a *Aggregator) CheckTransitiveDependencies(ctx context.Context, pkg model.PackageQuery, opts TransitiveOptions) (*model.TransitiveReport, error) {
	if a.DepsDev == nil {
		return nil, fmt.Errorf("deps.dev client is not configured")
	}
	normName, err := model.NormalizePackageName(pkg.Ecosystem, pkg.Name)
	if err != nil {
		return nil, err
	}
	pkg.Name = normName
	pkg.Version = strings.TrimSpace(pkg.Version)

	maxNodes := opts.MaxNodes
	if maxNodes <= 0 {
		maxNodes = defaultMaxTransitiveNodes
	}
	if maxNodes > hardMaxTransitiveNodes {
		maxNodes = hardMaxTransitiveNodes
	}

	start := time.Now()
	graph, err := a.DepsDev.GetDependencies(ctx, pkg)
	graphStatus := datasource.StatusFromError("deps_dev_graph", err, time.Since(start))
	if err != nil {
		return nil, fmt.Errorf("resolve dependency graph for %s: %w", pkg.Label(), err)
	}
	if len(graph.Nodes) == 0 {
		return &model.TransitiveReport{
			Root:    pkg,
			Sources: []model.SourceStatus{graphStatus},
		}, nil
	}

	adj := make([][]int, len(graph.Nodes))
	for _, e := range graph.Edges {
		if e.FromNode >= 0 && e.FromNode < len(graph.Nodes) && e.ToNode >= 0 && e.ToNode < len(graph.Nodes) {
			adj[e.FromNode] = append(adj[e.FromNode], e.ToNode)
		}
	}

	// BFS from node 0 to capture shortest dependency paths and direct vs transitive distance.
	type bfsItem struct {
		idx   int
		depth int
		path  []string
	}
	visited := make([]bool, len(graph.Nodes))
	visited[0] = true
	queue := []bfsItem{{
		idx:   0,
		depth: 0,
		path:  []string{graph.Nodes[0].Package.Label()},
	}}

	type scannedNode struct {
		pkg    model.PackageQuery
		direct bool
		path   []string
	}
	nodesToScan := make([]scannedNode, 0, min(len(graph.Nodes), maxNodes))
	truncated := false
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]

		if len(nodesToScan) >= maxNodes {
			truncated = true
			break
		}
		isDirect := cur.depth == 1
		nodesToScan = append(nodesToScan, scannedNode{
			pkg:    graph.Nodes[cur.idx].Package,
			direct: isDirect,
			path:   cur.path,
		})

		for _, next := range adj[cur.idx] {
			if visited[next] {
				continue
			}
			visited[next] = true
			nextPath := make([]string, len(cur.path)+1)
			copy(nextPath, cur.path)
			nextPath[len(cur.path)] = graph.Nodes[next].Package.Label()
			queue = append(queue, bfsItem{
				idx:   next,
				depth: cur.depth + 1,
				path:  nextPath,
			})
		}
	}
	if len(graph.Nodes) > maxNodes {
		truncated = true
	}

	pkgs := make([]model.PackageQuery, len(nodesToScan))
	metaByKey := make(map[string]scannedNode, len(nodesToScan))
	for i, n := range nodesToScan {
		pkgs[i] = n.pkg
		metaByKey[n.pkg.Key()] = n
	}

	batch, err := a.CheckPackages(ctx, pkgs, opts.CheckOptions)
	if err != nil {
		return nil, err
	}

	report := &model.TransitiveReport{
		Root:         graph.Nodes[0].Package,
		TotalNodes:   len(graph.Nodes),
		ScannedNodes: len(nodesToScan),
		Truncated:    truncated,
		Sources:      append([]model.SourceStatus{graphStatus}, batch.Sources...),
	}

	for _, res := range batch.Results {
		if !res.Vulnerable {
			continue
		}
		info := metaByKey[res.Package.Key()]
		report.VulnerableNodes++
		report.Summary.Merge(res.Summary)
		report.Findings = append(report.Findings, model.TransitiveDepFinding{
			Package:         res.Package,
			Direct:          info.direct,
			DependencyPath:  info.path,
			Vulnerabilities: res.Vulnerabilities,
			Summary:         res.Summary,
		})
	}
	return report, nil
}

func (a *Aggregator) enrichVulnerabilities(ctx context.Context, vulns []model.Vulnerability, includeNVD bool) ([]model.SourceStatus, []string) {
	ptrs := make([]*model.Vulnerability, len(vulns))
	for i := range vulns {
		ptrs[i] = &vulns[i]
	}
	return a.enrichVulnerabilityPointers(ctx, ptrs, includeNVD)
}

func (a *Aggregator) enrichVulnerabilityPointers(ctx context.Context, vulns []*model.Vulnerability, includeNVD bool) ([]model.SourceStatus, []string) {
	cveSet := make(map[string]struct{})
	cves := make([]string, 0)
	for _, v := range vulns {
		for _, id := range vulnAllIDs(*v) {
			u := strings.ToUpper(id)
			if strings.HasPrefix(u, "CVE-") {
				if _, ok := cveSet[u]; !ok {
					cveSet[u] = struct{}{}
					cves = append(cves, u)
				}
			}
		}
	}
	if len(cves) == 0 {
		return nil, nil
	}

	var (
		mu       sync.Mutex
		wg       sync.WaitGroup
		statuses []model.SourceStatus
		warnings []string
		kevMap   map[string]model.KEVInfo
		epssMap  map[string]model.EPSSInfo
		nvdMap   = make(map[string]*model.Vulnerability)
	)

	addStatus := func(st model.SourceStatus) {
		mu.Lock()
		statuses = append(statuses, st)
		mu.Unlock()
	}

	if a.KEV != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			m, err := a.KEV.LookupBatch(ctx, cves)
			st := datasource.StatusFromError("cisa_kev", err, time.Since(start))
			st.Count = len(m)
			addStatus(st)
			if err == nil {
				mu.Lock()
				kevMap = m
				mu.Unlock()
			}
		}()
	}

	if a.EPSS != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			m, err := a.EPSS.GetScores(ctx, cves)
			st := datasource.StatusFromError("epss", err, time.Since(start))
			st.Count = len(m)
			addStatus(st)
			mu.Lock()
			epssMap = m
			mu.Unlock()
		}()
	}

	if includeNVD && a.NVD != nil {
		capN := nvdCapUnauth
		if a.NVD.APIKey != "" {
			capN = nvdCapAuth
		}
		target := cves
		if len(cves) > capN {
			target = cves[:capN]
			warnings = append(warnings, fmt.Sprintf("NVD enrichment capped at %d/%d CVEs (set NVD_API_KEY to raise limit)", capN, len(cves)))
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			start := time.Now()
			var (
				firstErr error
				fetched  int
			)
			for _, cve := range target {
				if ctx.Err() != nil {
					break
				}
				nv, err := a.NVD.GetCVE(ctx, cve)
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
					continue
				}
				if nv != nil {
					mu.Lock()
					nvdMap[cve] = nv
					mu.Unlock()
					fetched++
				}
			}
			st := datasource.StatusFromError("nvd", firstErr, time.Since(start))
			if fetched > 0 && firstErr != nil {
				st.Status = "ok"
			}
			st.Count = fetched
			addStatus(st)
		}()
	}

	wg.Wait()

	for _, v := range vulns {
		ids := vulnAllIDs(*v)
		for _, raw := range ids {
			u := strings.ToUpper(raw)
			if kev, ok := kevMap[u]; ok {
				cp := kev
				v.KEV = &cp
			}
			if ep, ok := epssMap[u]; ok {
				if v.EPSS == nil || ep.Score > v.EPSS.Score {
					cp := ep
					v.EPSS = &cp
				}
			}
			if nv, ok := nvdMap[u]; ok {
				mergeInto(v, *nv)
			}
		}
	}

	return statuses, warnings
}

// mergeVulnerabilities deduplicates advisories using Union-Find across IDs and aliases.
func mergeVulnerabilities(in []model.Vulnerability) []model.Vulnerability {
	if len(in) == 0 {
		return nil
	}

	parent := make([]int, len(in))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}

	owner := make(map[string]int, len(in)*2)
	for i, v := range in {
		for _, id := range vulnAllIDs(v) {
			norm := strings.ToUpper(strings.TrimSpace(id))
			if norm == "" {
				continue
			}
			if first, exists := owner[norm]; exists {
				union(first, i)
			} else {
				owner[norm] = i
			}
		}
	}

	groups := make(map[int][]model.Vulnerability)
	order := make([]int, 0)
	for i, v := range in {
		root := find(i)
		if _, exists := groups[root]; !exists {
			order = append(order, root)
		}
		groups[root] = append(groups[root], v)
	}

	out := make([]model.Vulnerability, 0, len(order))
	for _, root := range order {
		items := groups[root]
		// Collect all distinct IDs and pick canonical ID by priority.
		allIDs := make([]string, 0)
		for _, item := range items {
			allIDs = append(allIDs, vulnAllIDs(item)...)
		}
		allIDs = dedupePreserve(allIDs)
		canonicalID := pickCanonicalID(allIDs)

		merged := items[0]
		merged.ID = canonicalID
		merged.Aliases = nil
		for _, item := range items[1:] {
			mergeInto(&merged, item)
		}
		aliases := make([]string, 0, len(allIDs))
		for _, id := range allIDs {
			if !strings.EqualFold(id, canonicalID) {
				aliases = append(aliases, id)
			}
		}
		merged.Aliases = dedupeSorted(aliases)
		merged.Sources = dedupeSorted(merged.Sources)
		merged.CWEs = dedupeSorted(merged.CWEs)
		merged.FixedVersions = dedupeSorted(merged.FixedVersions)
		merged.References = dedupePreserve(merged.References)
		out = append(out, merged)
	}
	return out
}

func mergeInto(dst *model.Vulnerability, src model.Vulnerability) {
	dst.Sources = dedupeSorted(append(dst.Sources, src.Sources...))
	if dst.Summary == "" && src.Summary != "" {
		dst.Summary = src.Summary
	}
	if len(src.Details) > len(dst.Details) {
		dst.Details = src.Details
	}
	if src.Severity.Rank() > dst.Severity.Rank() {
		dst.Severity = src.Severity
	}
	dst.CVSS = mergeCVSS(dst.CVSS, src.CVSS)
	dst.CWEs = dedupeSorted(append(dst.CWEs, src.CWEs...))
	dst.FixedVersions = dedupeSorted(append(dst.FixedVersions, src.FixedVersions...))
	dst.References = dedupePreserve(append(dst.References, src.References...))
	dst.Affected = append(dst.Affected, src.Affected...)
	if dst.Published == "" || (src.Published != "" && src.Published < dst.Published) {
		dst.Published = src.Published
	}
	if src.Modified > dst.Modified {
		dst.Modified = src.Modified
	}
	if dst.Withdrawn == "" {
		dst.Withdrawn = src.Withdrawn
	}
	if src.IsMalware {
		dst.IsMalware = true
	}
	if dst.KEV == nil && src.KEV != nil {
		cp := *src.KEV
		dst.KEV = &cp
	}
	if src.EPSS != nil && (dst.EPSS == nil || src.EPSS.Score > dst.EPSS.Score) {
		cp := *src.EPSS
		dst.EPSS = &cp
	}
}

func mergeCVSS(a, b []model.CVSSScore) []model.CVSSScore {
	out := make([]model.CVSSScore, 0, len(a)+len(b))
	seen := make(map[string]int, len(a)+len(b))
	add := func(sc model.CVSSScore) {
		key := sc.Source + "|" + sc.Version + "|" + sc.Vector
		if idx, exists := seen[key]; exists {
			if sc.Score > out[idx].Score {
				out[idx].Score = sc.Score
			}
			if out[idx].Severity == model.SeverityUnknown && sc.Severity != model.SeverityUnknown {
				out[idx].Severity = sc.Severity
			}
			return
		}
		seen[key] = len(out)
		out = append(out, sc)
	}
	for _, s := range a {
		add(s)
	}
	for _, s := range b {
		add(s)
	}
	return out
}

func finalizeVulnerabilities(in []model.Vulnerability, opts CheckOptions) []model.Vulnerability {
	out := make([]model.Vulnerability, 0, len(in))
	minRank := opts.MinSeverity.Rank()

	for _, v := range in {
		maxScore := 0.0
		for _, sc := range v.CVSS {
			if sc.Score > maxScore {
				maxScore = sc.Score
			}
		}
		v.MaxCVSS = maxScore
		if v.Severity == model.SeverityUnknown && maxScore > 0 {
			v.Severity = model.SeverityFromCVSS(maxScore)
		}
		if opts.MinSeverity != "" && opts.MinSeverity != model.SeverityUnknown && v.Severity.Rank() < minRank {
			continue
		}
		if !opts.IncludeDetails {
			v.Details = ""
		}
		out = append(out, v)
	}

	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		aKEV := a.KEV != nil && a.KEV.InCatalog
		bKEV := b.KEV != nil && b.KEV.InCatalog
		if aKEV != bKEV {
			return aKEV
		}
		if a.IsMalware != b.IsMalware {
			return a.IsMalware
		}
		if a.Severity.Rank() != b.Severity.Rank() {
			return a.Severity.Rank() > b.Severity.Rank()
		}
		if a.MaxCVSS != b.MaxCVSS {
			return a.MaxCVSS > b.MaxCVSS
		}
		aEPSS, bEPSS := 0.0, 0.0
		if a.EPSS != nil {
			aEPSS = a.EPSS.Score
		}
		if b.EPSS != nil {
			bEPSS = b.EPSS.Score
		}
		if aEPSS != bEPSS {
			return aEPSS > bEPSS
		}
		return a.ID < b.ID
	})
	return out
}

func buildPackageReport(pkg model.PackageQuery, meta *model.PackageMetadata, vulns []model.Vulnerability, statuses []model.SourceStatus, warnings []string) model.PackageReport {
	var summary model.SeveritySummary
	allFixed := make([]string, 0)
	for _, v := range vulns {
		summary.Add(v)
		allFixed = append(allFixed, v.FixedVersions...)
	}
	recFix := pickRecommendedFix(pkg.Ecosystem, allFixed)
	if recFix == "" && meta != nil && len(vulns) > 0 {
		recFix = meta.LatestVersion
	}

	return model.PackageReport{
		Package:               pkg,
		Metadata:              meta,
		Vulnerable:            len(vulns) > 0,
		VulnerabilityCount:    len(vulns),
		Summary:               summary,
		Vulnerabilities:       vulns,
		RecommendedFixVersion: recFix,
		Sources:               statuses,
		Warnings:              dedupePreserve(warnings),
	}
}

func pickRecommendedFix(eco model.Ecosystem, fixed []string) string {
	fixed = dedupePreserve(fixed)
	if len(fixed) == 0 {
		return ""
	}
	best := fixed[0]
	for _, f := range fixed[1:] {
		if eco == model.EcosystemGo {
			svF := model.GoVersionForSemver(f)
			svB := model.GoVersionForSemver(best)
			if semver.IsValid(svF) && semver.IsValid(svB) {
				if semver.Compare(svF, svB) > 0 {
					best = f
				}
				continue
			}
		}
		if compareSimpleVersions(f, best) > 0 {
			best = f
		}
	}
	return best
}

func compareSimpleVersions(a, b string) int {
	pa := strings.Split(strings.TrimPrefix(a, "v"), ".")
	pb := strings.Split(strings.TrimPrefix(b, "v"), ".")
	n := max(len(pa), len(pb))
	for i := range n {
		sa, sb := "0", "0"
		if i < len(pa) {
			sa = pa[i]
		}
		if i < len(pb) {
			sb = pb[i]
		}
		if sa == sb {
			continue
		}
		var na, nb int
		_, errA := fmt.Sscanf(sa, "%d", &na)
		_, errB := fmt.Sscanf(sb, "%d", &nb)
		if errA == nil && errB == nil {
			if na > nb {
				return 1
			}
			if na < nb {
				return -1
			}
			continue
		}
		if sa > sb {
			return 1
		}
		return -1
	}
	return 0
}

func pickCanonicalID(ids []string) string {
	if len(ids) == 0 {
		return ""
	}
	best := ids[0]
	bestPrio := idPriority(best)
	for _, id := range ids[1:] {
		p := idPriority(id)
		if p > bestPrio || (p == bestPrio && id < best) {
			best = id
			bestPrio = p
		}
	}
	return best
}

func idPriority(id string) int {
	u := strings.ToUpper(id)
	switch {
	case strings.HasPrefix(u, "CVE-"):
		return 5
	case strings.HasPrefix(u, "GHSA-"):
		return 4
	case strings.HasPrefix(u, "GO-"), strings.HasPrefix(u, "RUSTSEC-"):
		return 3
	case strings.HasPrefix(u, "PYSEC-"):
		return 2
	default:
		return 1
	}
}

func vulnAllIDs(v model.Vulnerability) []string {
	ids := make([]string, 0, 1+len(v.Aliases))
	if v.ID != "" {
		ids = append(ids, v.ID)
	}
	ids = append(ids, v.Aliases...)
	return ids
}

func collectAllIDs(vs []model.Vulnerability) []string {
	all := make([]string, 0, len(vs)*2)
	for _, v := range vs {
		all = append(all, vulnAllIDs(v)...)
	}
	return dedupePreserve(all)
}

func dedupePreserve(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		key := strings.ToUpper(s)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, s)
	}
	return out
}

func dedupeSorted(in []string) []string {
	out := dedupePreserve(in)
	sort.Strings(out)
	return out
}
