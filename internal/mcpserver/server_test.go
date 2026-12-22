package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"vuln-checker-mcp/internal/aggregator"
	"vuln-checker-mcp/internal/datasource"
	"vuln-checker-mcp/internal/model"
)

func TestMCPServerEndToEnd(t *testing.T) {
	osvSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/query":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"vulns": []map[string]any{{
					"id":                "GHSA-test-0001-0002",
					"aliases":           []string{"CVE-2024-4242"},
					"summary":           "Test vulnerability",
					"database_specific": map[string]string{"severity": "HIGH"},
				}},
			})
		case "/v1/querybatch":
			var req struct {
				Queries []struct {
					Package struct {
						Name string `json:"name"`
					} `json:"package"`
				} `json:"queries"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			results := make([]map[string]any, len(req.Queries))
			for i, q := range req.Queries {
				if q.Package.Name == "example.com/lib" || q.Package.Name == "lodash" {
					results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-test-0001-0002"}}}
				} else {
					results[i] = map[string]any{"vulns": []map[string]string{}}
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-test-0001-0002":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-test-0001-0002",
				"aliases":           []string{"CVE-2024-4242"},
				"summary":           "Test vulnerability",
				"database_specific": map[string]string{"severity": "HIGH"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer osvSrv.Close()

	agg := &aggregator.Aggregator{
		OSV: datasource.NewOSVClient(osvSrv.Client()),
	}
	agg.OSV.BaseURL = osvSrv.URL

	server := New(agg)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0.0"}, nil)

	clientTr, serverTr := mcp.NewInMemoryTransports()
	ctx := context.Background()

	serverSess, err := server.Connect(ctx, serverTr, nil)
	if err != nil {
		t.Fatalf("server.Connect failed: %v", err)
	}
	defer serverSess.Close()

	clientSess, err := client.Connect(ctx, clientTr, nil)
	if err != nil {
		t.Fatalf("client.Connect failed: %v", err)
	}
	defer clientSess.Close()

	// Verify all 6 tools are registered.
	toolsRes, err := clientSess.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools failed: %v", err)
	}
	if len(toolsRes.Tools) != 6 {
		t.Fatalf("expected 6 tools, got %d", len(toolsRes.Tools))
	}

	// Verify check_package call.
	callRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "check_package",
		Arguments: map[string]any{
			"ecosystem": "javascript",
			"name":      "lodash",
			"version":   "4.17.15",
		},
	})
	if err != nil || callRes.IsError {
		t.Fatalf("check_package failed: res=%+v err=%v", callRes, err)
	}
	if len(callRes.Content) == 0 {
		t.Fatalf("expected non-empty content from check_package")
	}
	text, ok := callRes.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent, got %T", callRes.Content[0])
	}
	var pkgRep model.PackageReport
	if err := json.Unmarshal([]byte(text.Text), &pkgRep); err != nil {
		t.Fatalf("unmarshal check_package output: %v", err)
	}
	if !pkgRep.Vulnerable || pkgRep.Vulnerabilities[0].ID != "CVE-2024-4242" {
		t.Fatalf("unexpected check_package report: %+v", pkgRep)
	}

	// Verify scan_manifest with raw content (default only_vulnerable=true filters out clean pkg).
	goModContent := "module example.com/demo\ngo 1.24\nrequire (\n\texample.com/lib v1.0.0\n\texample.com/clean v1.0.0\n)\n"
	scanRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "scan_manifest",
		Arguments: map[string]any{
			"filename": "go.mod",
			"content":  goModContent,
		},
	})
	if err != nil || scanRes.IsError {
		t.Fatalf("scan_manifest failed: res=%+v err=%v", scanRes, err)
	}
	var scanRep model.ManifestScanReport
	if err := json.Unmarshal([]byte(scanRes.Content[0].(*mcp.TextContent).Text), &scanRep); err != nil {
		t.Fatalf("unmarshal scan_manifest output: %v", err)
	}
	if scanRep.TotalDependencies != 2 || scanRep.VulnerablePackages != 1 || len(scanRep.Results) != 1 {
		t.Fatalf("expected 2 total / 1 vulnerable / 1 filtered result, got %+v", scanRep)
	}

	// Verify scan_manifest with only_vulnerable=false includes clean packages.
	scanAllRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "scan_manifest",
		Arguments: map[string]any{
			"filename":        "go.mod",
			"content":         goModContent,
			"only_vulnerable": false,
		},
	})
	if err != nil || scanAllRes.IsError {
		t.Fatalf("scan_manifest (only_vulnerable=false) failed: res=%+v err=%v", scanAllRes, err)
	}
	var scanAllRep model.ManifestScanReport
	if err := json.Unmarshal([]byte(scanAllRes.Content[0].(*mcp.TextContent).Text), &scanAllRep); err != nil {
		t.Fatalf("unmarshal scan_manifest all output: %v", err)
	}
	if len(scanAllRep.Results) != 2 {
		t.Fatalf("expected 2 results when only_vulnerable=false, got %d", len(scanAllRep.Results))
	}

	// Verify check_packages.
	batchRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "check_packages",
		Arguments: map[string]any{
			"packages": []map[string]any{
				{"ecosystem": "javascript", "name": "lodash", "version": "4.17.15"},
				{"ecosystem": "go", "name": "example.com/clean", "version": "v1.0.0"},
			},
		},
	})
	if err != nil || batchRes.IsError {
		t.Fatalf("check_packages failed: res=%+v err=%v", batchRes, err)
	}
	var batchRep model.BatchReport
	if err := json.Unmarshal([]byte(batchRes.Content[0].(*mcp.TextContent).Text), &batchRep); err != nil {
		t.Fatalf("unmarshal check_packages output: %v", err)
	}
	if batchRep.TotalPackages != 2 || batchRep.VulnerablePackages != 1 {
		t.Fatalf("unexpected check_packages report: %+v", batchRep)
	}

	// Verify get_vulnerability.
	vulnRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "get_vulnerability",
		Arguments: map[string]any{"id": "GHSA-test-0001-0002"},
	})
	if err != nil || vulnRes.IsError {
		t.Fatalf("get_vulnerability failed: res=%+v err=%v", vulnRes, err)
	}
	var vulnRep model.VulnerabilityDetailReport
	if err := json.Unmarshal([]byte(vulnRes.Content[0].(*mcp.TextContent).Text), &vulnRep); err != nil {
		t.Fatalf("unmarshal get_vulnerability output: %v", err)
	}
	if !vulnRep.Found || vulnRep.Vulnerability == nil || vulnRep.Vulnerability.ID != "CVE-2024-4242" {
		t.Fatalf("unexpected get_vulnerability report: %+v", vulnRep)
	}

	// Verify list_datasources tool.
	listRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "list_datasources",
		Arguments: map[string]any{},
	})
	if err != nil || listRes.IsError {
		t.Fatalf("list_datasources failed: res=%+v err=%v", listRes, err)
	}
	var listOut ListDatasourcesOutput
	if err := json.Unmarshal([]byte(listRes.Content[0].(*mcp.TextContent).Text), &listOut); err != nil {
		t.Fatalf("unmarshal list_datasources output: %v", err)
	}
	if len(listOut.Datasources) != 10 {
		t.Fatalf("expected 10 datasources from tool, got %d", len(listOut.Datasources))
	}

	// Verify Rust check_package and Cargo.lock scan_manifest.
	rustCallRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "check_package",
		Arguments: map[string]any{
			"ecosystem": "rust",
			"name":      "h2",
			"version":   "0.4.15",
		},
	})
	if err != nil || rustCallRes.IsError {
		t.Fatalf("check_package rust failed: res=%+v err=%v", rustCallRes, err)
	}
	cargoLock := `
[[package]]
name = "lodash"
version = "4.17.15"
source = "registry+https://github.com/rust-lang/crates.io-index"
`
	rustScanRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name: "scan_manifest",
		Arguments: map[string]any{
			"filename": "Cargo.lock",
			"content":  cargoLock,
		},
	})
	if err != nil || rustScanRes.IsError {
		t.Fatalf("scan_manifest Cargo.lock failed: res=%+v err=%v", rustScanRes, err)
	}
	var rustScanRep model.ManifestScanReport
	if err := json.Unmarshal([]byte(rustScanRes.Content[0].(*mcp.TextContent).Text), &rustScanRep); err != nil {
		t.Fatalf("unmarshal Cargo.lock scan output: %v", err)
	}
	if rustScanRep.TotalDependencies != 1 || rustScanRep.VulnerablePackages != 1 {
		t.Fatalf("unexpected Cargo.lock scan report: %+v", rustScanRep)
	}

	// Verify vuln://datasources resource.
	resResult, err := clientSess.ReadResource(ctx, &mcp.ReadResourceParams{URI: "vuln://datasources"})
	if err != nil || len(resResult.Contents) != 1 {
		t.Fatalf("ReadResource failed: res=%+v err=%v", resResult, err)
	}
	var dsList []model.DatasourceInfo
	if err := json.Unmarshal([]byte(resResult.Contents[0].Text), &dsList); err != nil {
		t.Fatalf("unmarshal resource failed: %v", err)
	}
	if len(dsList) != 10 {
		t.Fatalf("expected 10 datasources in resource, got %d", len(dsList))
	}

	// Verify validation error on unsupported ecosystem.
	badRes, err := clientSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "check_package",
		Arguments: map[string]any{"ecosystem": "cobol", "name": "foo"},
	})
	if err == nil && (badRes == nil || !badRes.IsError) {
		t.Fatalf("expected error for unsupported ecosystem, got %+v", badRes)
	}
}
