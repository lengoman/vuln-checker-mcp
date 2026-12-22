package aggregator

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"vuln-checker-mcp/internal/datasource"
	"vuln-checker-mcp/internal/model"
)

func TestMergeDeduplicationAndSorting(t *testing.T) {
	raw := []model.Vulnerability{
		{
			ID:            "GHSA-1111-2222-3333",
			Aliases:       []string{"CVE-2024-9999"},
			Summary:       "From GHSA",
			Severity:      model.SeverityHigh,
			FixedVersions: []string{"1.2.3"},
			Sources:       []string{"ghsa"},
		},
		{
			ID:            "PYSEC-2024-42",
			Aliases:       []string{"GHSA-1111-2222-3333"},
			Details:       "Longer details from OSV/PYSEC",
			Severity:      model.SeverityMedium,
			FixedVersions: []string{"1.2.4"},
			Sources:       []string{"osv"},
		},
		{
			ID:       "CVE-2024-0001",
			Summary:  "Lower severity but in KEV",
			Severity: model.SeverityMedium,
			Sources:  []string{"osv"},
			KEV:      &model.KEVInfo{InCatalog: true},
		},
	}

	merged := mergeVulnerabilities(raw)
	if len(merged) != 2 {
		t.Fatalf("expected 2 merged vulns via transitive alias union, got %d: %+v", len(merged), merged)
	}

	final := finalizeVulnerabilities(merged, CheckOptions{IncludeDetails: true})
	if final[0].ID != "CVE-2024-0001" {
		t.Fatalf("expected KEV vuln first, got %s", final[0].ID)
	}
	if final[1].ID != "CVE-2024-9999" {
		t.Fatalf("expected canonical CVE-2024-9999, got %s", final[1].ID)
	}
	if len(final[1].Sources) != 2 || final[1].Details != "Longer details from OSV/PYSEC" || final[1].Severity != model.SeverityHigh {
		t.Fatalf("unexpected merged record: %+v", final[1])
	}
}

func TestCheckPackagePartialFailureAndEnrichment(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulns": []map[string]any{{
				"id":       "GHSA-aaaa-bbbb-cccc",
				"aliases":  []string{"CVE-2021-44228"},
				"summary":  "Log4Shell",
				"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
					"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "2.17.1"}}}},
				}},
			}},
		})
	}))
	defer osvSrv.Close()

	// Failing GHSA server to verify partial resilience.
	ghsaSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer ghsaSrv.Close()

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{
				"cveID":                      "CVE-2021-44228",
				"knownRansomwareCampaignUse": "Known",
				"requiredAction":             "Upgrade",
			}},
		})
	}))
	defer kevSrv.Close()

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{{
				"cve":        "CVE-2021-44228",
				"epss":       "0.97",
				"percentile": "0.99",
				"date":       "2026-12-19",
			}},
		})
	}))
	defer epssSrv.Close()

	nvdSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{
				"cve": map[string]any{
					"id":           "CVE-2021-44228",
					"descriptions": []map[string]string{{"lang": "en", "value": "Official NVD description"}},
					"metrics": map[string]any{
						"cvssMetricV31": []map[string]any{{
							"type": "Primary",
							"cvssData": map[string]any{
								"version":      "3.1",
								"baseScore":    10.0,
								"baseSeverity": "CRITICAL",
								"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
							},
						}},
					},
				},
			}},
		})
	}))
	defer nvdSrv.Close()

	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer depsSrv.Close()

	agg := &Aggregator{
		OSV:     datasource.NewOSVClient(osvSrv.Client()),
		GHSA:    datasource.NewGHSAClient(ghsaSrv.Client(), ""),
		NVD:     datasource.NewNVDClient(nvdSrv.Client(), ""),
		KEV:     datasource.NewKEVClient(kevSrv.Client()),
		EPSS:    datasource.NewEPSSClient(epssSrv.Client()),
		DepsDev: datasource.NewDepsDevClient(depsSrv.Client()),
	}
	agg.OSV.BaseURL = osvSrv.URL
	agg.GHSA.BaseURL = ghsaSrv.URL
	agg.NVD.BaseURL = nvdSrv.URL
	agg.KEV.FeedURL = kevSrv.URL
	agg.EPSS.BaseURL = epssSrv.URL
	agg.DepsDev.BaseURL = depsSrv.URL

	rep, err := agg.CheckPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemJava,
		Name:      "org.apache.logging.log4j:log4j-core",
		Version:   "2.14.1",
	}, CheckOptions{IncludeDetails: true, IncludeNVD: true})
	if err != nil {
		t.Fatalf("CheckPackage failed: %v", err)
	}
	if !rep.Vulnerable || rep.VulnerabilityCount != 1 {
		t.Fatalf("expected 1 vuln, got %+v", rep)
	}
	v := rep.Vulnerabilities[0]
	if v.ID != "CVE-2021-44228" || v.Severity != model.SeverityCritical || v.MaxCVSS != 10.0 {
		t.Fatalf("unexpected enriched vuln: %+v", v)
	}
	if v.KEV == nil || !v.KEV.InCatalog || v.EPSS == nil || v.EPSS.Score != 0.97 {
		t.Fatalf("missing KEV/EPSS enrichment: %+v", v)
	}
	if rep.RecommendedFixVersion != "2.17.1" {
		t.Fatalf("expected recommended fix 2.17.1, got %q", rep.RecommendedFixVersion)
	}
	if rep.Summary.InCISAKEV != 1 || rep.Summary.Critical != 1 {
		t.Fatalf("unexpected summary: %+v", rep.Summary)
	}
}

func TestCheckTransitiveDependencies(t *testing.T) {
	depsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"nodes": []map[string]any{
				{"versionKey": map[string]string{"system": "NPM", "name": "app", "version": "1.0.0"}},
				{"versionKey": map[string]string{"system": "NPM", "name": "mid", "version": "2.0.0"}},
				{"versionKey": map[string]string{"system": "NPM", "name": "leaf", "version": "0.1.0"}},
			},
			"edges": []map[string]any{
				{"fromNode": 0, "toNode": 1},
				{"fromNode": 1, "toNode": 2},
			},
		})
	}))
	defer depsSrv.Close()

	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{"vulns": []map[string]string{}},
					{"vulns": []map[string]string{}},
					{"vulns": []map[string]string{{"id": "GHSA-leaf-0001-0002"}}},
				},
			})
		case "/v1/vulns/GHSA-leaf-0001-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-leaf-0001-0002",
				"summary":           "Leaf vuln",
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	agg := &Aggregator{
		OSV:     datasource.NewOSVClient(osvSrv.Client()),
		DepsDev: datasource.NewDepsDevClient(depsSrv.Client()),
	}
	agg.OSV.BaseURL = osvSrv.URL
	agg.DepsDev.BaseURL = depsSrv.URL

	rep, err := agg.CheckTransitiveDependencies(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemJavaScript,
		Name:      "app",
		Version:   "1.0.0",
	}, TransitiveOptions{MaxNodes: 10})
	if err != nil {
		t.Fatalf("CheckTransitiveDependencies failed: %v", err)
	}
	if rep.TotalNodes != 3 || rep.VulnerableNodes != 1 {
		t.Fatalf("unexpected transitive summary: %+v", rep)
	}
	f := rep.Findings[0]
	if f.Direct || len(f.DependencyPath) != 3 || f.DependencyPath[2] != "leaf@0.1.0" {
		t.Fatalf("unexpected dependency path: %+v", f)
	}
}

func TestCheckPackageRust(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulns": []map[string]any{{
				"id":      "RUSTSEC-2026-0258",
				"aliases": []string{"GHSA-q83h-524g-xf6h", "CVE-2026-12345"},
				"summary": "h2 unbounded empty DATA frames",
				"database_specific": map[string]string{
					"severity": "HIGH",
				},
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "crates.io", "name": "h2"},
					"ranges": []map[string]any{{
						"type":   "SEMVER",
						"events": []map[string]string{{"introduced": "0.0.0-0"}, {"fixed": "0.4.16"}},
					}},
				}},
			}},
		})
	}))
	defer osvSrv.Close()

	cratesSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"version": map[string]any{
				"num":     "0.4.15",
				"yanked":  true,
				"license": "MIT",
			},
		})
	}))
	defer cratesSrv.Close()

	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{
				"cveID":          "CVE-2026-12345",
				"requiredAction": "Upgrade h2",
			}},
		})
	}))
	defer kevSrv.Close()

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]string{{
				"cve":        "CVE-2026-12345",
				"epss":       "0.42",
				"percentile": "0.95",
				"date":       "2026-12-19",
			}},
		})
	}))
	defer epssSrv.Close()

	agg := &Aggregator{
		OSV:      datasource.NewOSVClient(osvSrv.Client()),
		CratesIO: datasource.NewCratesIOClient(cratesSrv.Client()),
		KEV:      datasource.NewKEVClient(kevSrv.Client()),
		EPSS:     datasource.NewEPSSClient(epssSrv.Client()),
	}
	agg.OSV.BaseURL = osvSrv.URL
	agg.CratesIO.BaseURL = cratesSrv.URL
	agg.KEV.FeedURL = kevSrv.URL
	agg.EPSS.BaseURL = epssSrv.URL

	rep, err := agg.CheckPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemRust,
		Name:      "h2",
		Version:   "0.4.15",
	}, CheckOptions{IncludeDetails: true})
	if err != nil {
		t.Fatalf("CheckPackage rust failed: %v", err)
	}
	if !rep.Vulnerable || rep.RecommendedFixVersion != "0.4.16" {
		t.Fatalf("unexpected rust report: %+v", rep)
	}
	if rep.Metadata == nil || !rep.Metadata.Yanked || len(rep.Warnings) == 0 {
		t.Fatalf("expected yanked metadata and warning, got meta=%+v warnings=%+v", rep.Metadata, rep.Warnings)
	}
	v := rep.Vulnerabilities[0]
	if v.ID != "CVE-2026-12345" || v.KEV == nil || !v.KEV.InCatalog || v.EPSS == nil || v.EPSS.Score != 0.42 {
		t.Fatalf("missing KEV/EPSS enrichment on rust vuln: %+v", v)
	}
}
