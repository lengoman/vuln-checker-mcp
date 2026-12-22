package datasource

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"vuln-checker-mcp/internal/model"
)

func TestOSVClientQueryAndBatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/query":
			var req osvQueryRequest
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				t.Errorf("decode query: %v", err)
			}
			if req.Package.Ecosystem != "Go" || req.Version != "1.20.2" {
				t.Errorf("expected Go 1.20.2 without v prefix, got %+v", req)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulns": []map[string]any{{
					"id":       "GO-2023-1234",
					"aliases":  []string{"CVE-2023-9999"},
					"summary":  "Sample Go vuln",
					"severity": []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}},
					"database_specific": map[string]any{
						"severity": "HIGH",
						"cwe_ids":  []string{"CWE-79"},
					},
					"affected": []map[string]any{{
						"package": map[string]string{"ecosystem": "Go", "name": "example.com/mod"},
						"ranges": []map[string]any{{
							"type": "SEMVER",
							"events": []map[string]string{
								{"introduced": "0"},
								{"fixed": "1.20.3"},
							},
						}},
						"ecosystem_specific": map[string]any{
							"imports": []map[string]any{{"path": "example.com/mod/sub", "symbols": []string{"Parse"}}},
						},
					}},
					"references": []map[string]string{{"type": "ADVISORY", "url": "https://example.com/adv"}},
				}},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/querybatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"results": []map[string]any{
					{"vulns": []map[string]string{{"id": "GHSA-aaaa-bbbb-cccc"}}},
					{"vulns": []map[string]string{}},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/v1/vulns/GHSA-aaaa-bbbb-cccc":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GHSA-aaaa-bbbb-cccc",
				"aliases": []string{"CVE-2024-0001"},
				"summary": "Hydrated vuln",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewOSVClient(srv.Client())
	c.BaseURL = srv.URL

	vulns, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemGo,
		Name:      "example.com/mod",
		Version:   "v1.20.2",
	})
	if err != nil {
		t.Fatalf("QueryPackage failed: %v", err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GO-2023-1234" || vulns[0].Severity != model.SeverityHigh {
		t.Fatalf("unexpected vulns: %+v", vulns)
	}
	if len(vulns[0].Affected) != 1 || len(vulns[0].Affected[0].Symbols) != 1 || vulns[0].Affected[0].Symbols[0] != "example.com/mod/sub.Parse" {
		t.Fatalf("expected Go symbol extraction, got %+v", vulns[0].Affected)
	}

	batch, err := c.QueryBatch(context.Background(), []model.PackageQuery{
		{Ecosystem: model.EcosystemJavaScript, Name: "lodash", Version: "4.17.15"},
		{Ecosystem: model.EcosystemPython, Name: "requests", Version: "2.32.0"},
	})
	if err != nil {
		t.Fatalf("QueryBatch failed: %v", err)
	}
	if len(batch) != 2 || len(batch[0]) != 1 || batch[0][0].Summary != "Hydrated vuln" || len(batch[1]) != 0 {
		t.Fatalf("unexpected batch result: %+v", batch)
	}
}

func TestGHSAClientDefensiveUnmarshalAndRateLimit(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			if got := r.Header.Get("Authorization"); got != "Bearer secret" {
				t.Errorf("expected bearer token, got %q", got)
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"ghsa_id":  "GHSA-1111-2222-3333",
					"cve_id":   "CVE-2024-1111",
					"type":     "malware",
					"summary":  "Malicious package",
					"severity": "critical",
					"cvss_severities": map[string]any{
						"cvss_v4": map[string]any{"score": 9.5, "vector_string": "CVSS:4.0/AV:N"},
					},
					"cwes":       []any{"CWE-506", map[string]string{"cwe_id": "CWE-94", "name": "Code Injection"}},
					"references": []any{"https://example.com/1", map[string]string{"url": "https://example.com/2"}},
					"vulnerabilities": []map[string]any{{
						"package":                  map[string]string{"ecosystem": "npm", "name": "evil"},
						"vulnerable_version_range": "< 1.2.3",
						"first_patched_version":    map[string]string{"identifier": "1.2.3"},
					}},
				},
			})
			return
		}
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"API rate limit exceeded"}`))
	}))
	defer srv.Close()

	c := NewGHSAClient(srv.Client(), "secret")
	c.BaseURL = srv.URL

	vulns, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemJavaScript,
		Name:      "evil",
		Version:   "1.0.0",
	})
	if err != nil {
		t.Fatalf("QueryPackage failed: %v", err)
	}
	if len(vulns) != 1 {
		t.Fatalf("expected 1 vuln, got %d", len(vulns))
	}
	v := vulns[0]
	if !v.IsMalware || v.Severity != model.SeverityCritical || len(v.CWEs) != 2 || len(v.References) != 2 || len(v.FixedVersions) != 1 || v.FixedVersions[0] != "1.2.3" {
		t.Fatalf("unexpected GHSA conversion: %+v", v)
	}

	if _, err := c.QueryPackage(context.Background(), model.PackageQuery{Ecosystem: model.EcosystemPython, Name: "flask"}); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited, got %v", err)
	}
}

func TestNVDClientParsing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("apiKey") != "nvd-key" {
			t.Errorf("missing apiKey header")
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]any{{
				"cve": map[string]any{
					"id":           "CVE-2021-44228",
					"published":    "2021-12-10T00:00:00.000",
					"lastModified": "2023-01-01T00:00:00.000",
					"descriptions": []map[string]string{{"lang": "en", "value": "Log4Shell RCE"}},
					"metrics": map[string]any{
						"cvssMetricV31": []map[string]any{{
							"source": "nvd@nist.gov",
							"type":   "Primary",
							"cvssData": map[string]any{
								"version":      "3.1",
								"vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
								"baseScore":    10.0,
								"baseSeverity": "CRITICAL",
							},
						}},
					},
					"weaknesses": []map[string]any{{
						"description": []map[string]string{
							{"lang": "en", "value": "CWE-502"},
							{"lang": "en", "value": "NVD-CWE-noinfo"},
						},
					}},
					"references": []map[string]string{{"url": "https://logging.apache.org/log4j"}},
				},
			}},
		})
	}))
	defer srv.Close()

	c := NewNVDClient(srv.Client(), "nvd-key")
	c.BaseURL = srv.URL

	v, err := c.GetCVE(context.Background(), "cve-2021-44228")
	if err != nil {
		t.Fatalf("GetCVE failed: %v", err)
	}
	if v.ID != "CVE-2021-44228" || v.Severity != model.SeverityCritical || len(v.CWEs) != 1 || v.CWEs[0] != "CWE-502" {
		t.Fatalf("unexpected NVD vuln: %+v", v)
	}
}

func TestKEVAndEPSSClients(t *testing.T) {
	kevSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulnerabilities": []map[string]string{{
				"cveID":                      "CVE-2021-44228",
				"vendorProject":              "Apache",
				"product":                    "Log4j2",
				"vulnerabilityName":          "Log4Shell",
				"dateAdded":                  "2021-12-10",
				"dueDate":                    "2021-12-24",
				"requiredAction":             "Apply updates",
				"knownRansomwareCampaignUse": "Known",
			}},
		})
	}))
	defer kevSrv.Close()

	kev := NewKEVClient(kevSrv.Client())
	kev.FeedURL = kevSrv.URL

	info, err := kev.Lookup(context.Background(), "CVE-2021-44228")
	if err != nil || info == nil || !info.InCatalog || info.KnownRansomware != "Known" {
		t.Fatalf("unexpected KEV info: %+v, err=%v", info, err)
	}
	miss, err := kev.Lookup(context.Background(), "CVE-1999-0001")
	if err != nil || miss != nil {
		t.Fatalf("expected KEV miss nil, got %+v, %v", miss, err)
	}

	epssSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"status": "OK",
			"data": []map[string]string{{
				"cve":        "CVE-2021-44228",
				"epss":       "0.972240000",
				"percentile": "0.999990000",
				"date":       "2026-12-19",
			}},
		})
	}))
	defer epssSrv.Close()

	epss := NewEPSSClient(epssSrv.Client())
	epss.BaseURL = epssSrv.URL

	scores, err := epss.GetScores(context.Background(), []string{"CVE-2021-44228", "CVE-2021-44228"})
	if err != nil {
		t.Fatalf("GetScores failed: %v", err)
	}
	if sc := scores["CVE-2021-44228"]; sc.Score < 0.97 || sc.Percentile < 0.99 {
		t.Fatalf("unexpected EPSS score: %+v", sc)
	}
}

func TestDepsDevClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawPath := r.URL.EscapedPath()
		switch {
		case rawPath == "/v3/systems/go/packages/golang.org%2Fx%2Fcrypto/versions/v0.1.0":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versionKey":   map[string]string{"system": "GO", "name": "golang.org/x/crypto", "version": "v0.1.0"},
				"licenses":     []string{"BSD-3-Clause"},
				"advisoryKeys": []map[string]string{{"id": "GHSA-xxxx-yyyy-zzzz"}},
			})
		case rawPath == "/v3/advisories/GHSA-xxxx-yyyy-zzzz":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"advisoryKey": map[string]string{"id": "GHSA-xxxx-yyyy-zzzz"},
				"url":         "https://osv.dev/vulnerability/GHSA-xxxx-yyyy-zzzz",
				"title":       "Crypto flaw",
				"aliases":     []string{"CVE-2022-27191"},
				"cvss3Score":  7.5,
				"cvss3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
			})
		case rawPath == "/v3/systems/go/packages/golang.org%2Fx%2Fcrypto":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"versions": []map[string]any{
					{"versionKey": map[string]string{"version": "v0.1.0"}, "isDefault": false},
					{"versionKey": map[string]string{"version": "v0.30.0"}, "isDefault": true},
				},
			})
		case rawPath == "/v3/systems/npm/packages/@scope%2Fapp/versions/1.0.0:dependencies":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nodes": []map[string]any{
					{"versionKey": map[string]string{"system": "NPM", "name": "@scope/app", "version": "1.0.0"}},
					{"versionKey": map[string]string{"system": "NPM", "name": "lodash", "version": "4.17.15"}},
				},
				"edges": []map[string]any{
					{"fromNode": 0, "toNode": 1, "requirement": "^4.17.0"},
				},
			})
		default:
			t.Errorf("unexpected deps.dev path: %s", rawPath)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewDepsDevClient(srv.Client())
	c.BaseURL = srv.URL

	res, err := c.GetVersion(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemGo,
		Name:      "golang.org/x/crypto",
		Version:   "0.1.0",
	})
	if err != nil {
		t.Fatalf("GetVersion failed: %v", err)
	}
	if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].Severity != model.SeverityHigh || len(res.Metadata.Licenses) != 1 {
		t.Fatalf("unexpected GetVersion result: %+v", res)
	}

	latest, err := c.GetLatestVersion(context.Background(), model.EcosystemGo, "golang.org/x/crypto")
	if err != nil || latest != "v0.30.0" {
		t.Fatalf("expected latest v0.30.0, got %q, err=%v", latest, err)
	}

	graph, err := c.GetDependencies(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemJavaScript,
		Name:      "@scope/app",
		Version:   "1.0.0",
	})
	if err != nil || len(graph.Nodes) != 2 || len(graph.Edges) != 1 {
		t.Fatalf("unexpected graph: %+v, err=%v", graph, err)
	}
}

func TestGoVulnDBClientSemverAndSubpackage(t *testing.T) {
	indexJSON, _ := json.Marshal([]goVulnIndexEntry{{
		Path: "golang.org/x/net",
		Vulns: []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
			Fixed    string `json:"fixed"`
		}{
			{ID: "GO-2023-2102", Modified: "2023-10-10T00:00:00Z", Fixed: "0.17.0"},
		},
	}})
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write(indexJSON)
	_ = gw.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index/modules.json.gz":
			w.Header().Set("Content-Type", "application/gzip")
			_, _ = w.Write(gzBuf.Bytes())
		case "/ID/GO-2023-2102.json":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":      "GO-2023-2102",
				"aliases": []string{"CVE-2023-44487"},
				"summary": "HTTP/2 rapid reset",
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "Go", "name": "golang.org/x/net"},
					"ranges": []map[string]any{{
						"type":   "SEMVER",
						"events": []map[string]string{{"introduced": "0"}, {"fixed": "0.17.0"}},
					}},
					"ecosystem_specific": map[string]any{
						"imports": []map[string]any{{"path": "golang.org/x/net/http2", "symbols": []string{"Server"}}},
					},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewGoVulnDBClient(srv.Client())
	c.BaseURL = srv.URL

	// Affected subpackage version.
	vulns, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemGo,
		Name:      "golang.org/x/net/http2",
		Version:   "v0.16.0",
	})
	if err != nil || len(vulns) != 1 || vulns[0].ID != "GO-2023-2102" {
		t.Fatalf("expected GO-2023-2102 for v0.16.0, got %+v, err=%v", vulns, err)
	}

	// Fixed version should not match.
	fixed, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemGo,
		Name:      "golang.org/x/net",
		Version:   "v0.17.0",
	})
	if err != nil || len(fixed) != 0 {
		t.Fatalf("expected 0 vulns for fixed v0.17.0, got %+v, err=%v", fixed, err)
	}
}

func TestPyPIAndNPMClients(t *testing.T) {
	pypiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pypi/my-pkg/1.0.0/json" {
			t.Errorf("unexpected pypi path: %s", r.URL.Path)
		}
		withdrawn := "2024-01-01T00:00:00Z"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"info": map[string]any{"name": "my-pkg", "version": "1.0.0", "yanked": true, "yanked_reason": "security"},
			"vulnerabilities": []map[string]any{
				{"id": "PYSEC-2024-1", "aliases": []string{"CVE-2024-5555"}, "summary": "Active vuln", "fixed_in": []string{"1.0.1"}, "link": "https://osv.dev/PYSEC-2024-1"},
				{"id": "PYSEC-2024-2", "withdrawn": withdrawn},
			},
		})
	}))
	defer pypiSrv.Close()

	pypi := NewPyPIClient(pypiSrv.Client())
	pypi.BaseURL = pypiSrv.URL
	res, err := pypi.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemPython,
		Name:      "My_Pkg",
		Version:   "1.0.0",
	})
	if err != nil {
		t.Fatalf("PyPI query failed: %v", err)
	}
	if len(res.Vulnerabilities) != 1 || res.Vulnerabilities[0].ID != "PYSEC-2024-1" || !res.Metadata.Yanked {
		t.Fatalf("unexpected PyPI result: %+v", res)
	}

	npmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/-/npm/v1/security/advisories/bulk") {
			t.Errorf("unexpected npm path: %s", r.URL.Path)
		}
		patched := ">=4.17.21"
		_ = json.NewEncoder(w).Encode(map[string]any{
			"lodash": []map[string]any{{
				"id":                  1673,
				"url":                 "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
				"title":               "Command Injection in lodash",
				"severity":            "high",
				"vulnerable_versions": "<4.17.21",
				"patched_versions":    patched,
				"cwe":                 []string{"CWE-77"},
				"cvss":                map[string]any{"score": 7.2, "vectorString": "CVSS:3.1/AV:N"},
			}},
		})
	}))
	defer npmSrv.Close()

	npm := NewNPMClient(npmSrv.Client())
	npm.BaseURL = npmSrv.URL
	bulk, err := npm.QueryBatch(context.Background(), []model.PackageQuery{
		{Ecosystem: model.EcosystemJavaScript, Name: "lodash", Version: "4.17.20"},
	})
	if err != nil {
		t.Fatalf("NPM bulk query failed: %v", err)
	}
	if len(bulk["lodash"]) != 1 || bulk["lodash"][0].ID != "GHSA-35jh-r3h4-6jhm" || bulk["lodash"][0].FixedVersions[0] != "4.17.21" {
		t.Fatalf("unexpected NPM result: %+v", bulk)
	}
}

func TestCratesIOClient(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != UserAgent {
			t.Errorf("expected User-Agent %q, got %q", UserAgent, got)
		}
		switch r.URL.Path {
		case "/api/v1/crates/h2/0.4.15":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"version": map[string]any{
					"num":     "0.4.15",
					"yanked":  true,
					"license": "MIT",
				},
			})
		case "/api/v1/crates/h2":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"crate": map[string]any{
					"name":               "h2",
					"max_stable_version": "0.4.16",
					"max_version":        "0.5.0-alpha.1",
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewCratesIOClient(srv.Client())
	c.BaseURL = srv.URL

	verRes, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemRust,
		Name:      "h2",
		Version:   "0.4.15",
	})
	if err != nil {
		t.Fatalf("crates.io version query failed: %v", err)
	}
	if verRes == nil || verRes.Metadata == nil || !verRes.Metadata.Yanked || verRes.Metadata.YankedReason == "" || len(verRes.Metadata.Licenses) != 1 || verRes.Metadata.Licenses[0] != "MIT" {
		t.Fatalf("unexpected crates.io version metadata: %+v", verRes)
	}

	rootRes, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemRust,
		Name:      "h2",
	})
	if err != nil {
		t.Fatalf("crates.io crate query failed: %v", err)
	}
	if rootRes == nil || rootRes.Metadata == nil || rootRes.Metadata.LatestVersion != "0.4.16" {
		t.Fatalf("expected max_stable_version 0.4.16, got %+v", rootRes)
	}
}

func TestOSVClientRustSec(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req osvQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("decode query: %v", err)
		}
		if req.Package.Ecosystem != "crates.io" || req.Package.Name != "h2" || req.Version != "0.4.15" {
			t.Errorf("expected crates.io h2 0.4.15, got %+v", req)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vulns": []map[string]any{{
				"id":      "RUSTSEC-2026-0258",
				"aliases": []string{"GHSA-q83h-524g-xf6h"},
				"summary": "h2 unbounded empty DATA frames",
				"affected": []map[string]any{{
					"package": map[string]string{"ecosystem": "crates.io", "name": "h2"},
					"ranges": []map[string]any{{
						"type":   "SEMVER",
						"events": []map[string]string{{"introduced": "0.0.0-0"}, {"fixed": "0.4.16"}},
					}},
					"ecosystem_specific": map[string]any{
						"affects": map[string]any{
							"functions": []string{"h2::proto::streams::Streams::recv_data"},
						},
					},
				}},
			}},
		})
	}))
	defer srv.Close()

	c := NewOSVClient(srv.Client())
	c.BaseURL = srv.URL

	vulns, err := c.QueryPackage(context.Background(), model.PackageQuery{
		Ecosystem: model.EcosystemRust,
		Name:      "h2",
		Version:   "0.4.15",
	})
	if err != nil {
		t.Fatalf("QueryPackage rust failed: %v", err)
	}
	if len(vulns) != 1 || vulns[0].ID != "RUSTSEC-2026-0258" {
		t.Fatalf("unexpected rust vulns: %+v", vulns)
	}
	if len(vulns[0].Affected) != 1 || vulns[0].Affected[0].Ecosystem != model.EcosystemRust {
		t.Fatalf("expected EcosystemRust in affected range, got %+v", vulns[0].Affected)
	}
	if len(vulns[0].Affected[0].Symbols) != 1 || vulns[0].Affected[0].Symbols[0] != "h2::proto::streams::Streams::recv_data" {
		t.Fatalf("expected RustSec affected function symbol, got %+v", vulns[0].Affected[0].Symbols)
	}
}
