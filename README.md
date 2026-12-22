# vuln-checker-mcp

A Go Model Context Protocol (MCP) server for checking vulnerabilities in **Go**, **Python**, **Java**, **JavaScript/TypeScript**, and **Rust** packages across 10 official CVE, security advisory, package registry, and threat-intelligence datasources.

## Datasources

| Source | Role | Ecosystems | Optional Auth Env Var |
|---|---|---|---|
| **OSV.dev** | Primary aggregator (`query`, `querybatch`, `vulns`) | Go, Python, Java, JavaScript, Rust (RustSec) | — |
| **GitHub Advisory Database (GHSA)** | Primary reviewed & malware advisories | Go, Python, Java, JavaScript, Rust | `GITHUB_TOKEN` (60/hr → 5,000/hr) |
| **NIST NVD API 2.0** | Official CVE records, CVSS v2/v3/v4, CWEs | Go, Python, Java, JavaScript, Rust | `NVD_API_KEY` (5/30s → 50/30s) |
| **CISA KEV** | Active exploitation & ransomware catalog (cached 6h) | All (by CVE) | — |
| **FIRST EPSS** | 30-day exploitation probability & percentile (cached 6h) | All (by CVE) | — |
| **Google deps.dev (v3)** | Advisories, licenses, latest version, transitive graphs | Go, Python, Java, JavaScript, Rust | — |
| **Go Vulnerability Database** | Official `vuln.go.dev` module/stdlib DB with symbols | Go | — |
| **PyPI JSON API** | Official advisories, yanked status, latest version | Python | — |
| **npm Bulk Advisory API** | Official registry bulk security advisory check | JavaScript | — |
| **crates.io Registry API** | Yanked release status, license, latest stable version (1 req/s limit) | Rust | — |

Findings are deduplicated across datasources via Union-Find on vulnerability IDs and aliases (preferring `CVE-*` > `GHSA-*` > `GO-*` / `RUSTSEC-*` > `PYSEC-*`), enriched with CISA KEV / EPSS / optional NVD metrics, and sorted by active exploitation (`KEV`), malware flag, severity, CVSS score, and EPSS score.

## MCP Tools

1. **`check_package`** — Check a single package (and optional exact version) across all applicable datasources (`include_nvd` defaults to `true`).
2. **`check_packages`** — Batch-check multiple packages using OSV `querybatch`, npm bulk, cached GoVulnDB, CISA KEV, and FIRST EPSS (`include_nvd` defaults to `false`; direct per-package GHSA/deps.dev queries run for batches `<= 25`, or any size for GHSA when `GITHUB_TOKEN` is set).
3. **`scan_manifest`** — Scan a manifest/lockfile or recursively scan a project directory (prefers lockfiles over looser manifests in the same directory; `include_dev` and `only_vulnerable` default to `true`, `include_nvd` defaults to `false`).
   - **Go:** `go.mod`
   - **Rust:** `Cargo.toml`, `Cargo.lock`
   - **Python:** `requirements.txt` (`*requirements*.txt`), `pyproject.toml`, `Pipfile.lock`, `poetry.lock`, `uv.lock`
   - **Java:** `pom.xml`, `build.gradle`, `build.gradle.kts`
   - **JavaScript/TypeScript:** `package.json`, `package-lock.json` (v1/v2/v3), `yarn.lock` (v1/Berry), `pnpm-lock.yaml` (v6/v9)
4. **`get_vulnerability`** — Cross-reference a `CVE-*`, `GHSA-*`, `GO-*`, `RUSTSEC-*`, `PYSEC-*`, or OSV ID across upstream sources, following discovered aliases.
5. **`check_transitive_dependencies`** — Resolve a package's transitive dependency tree via `deps.dev` and report vulnerable direct and transitive dependencies with their shortest dependency chain.
6. **`list_datasources`** — Report all 10 datasources and current authentication status.

Also exposes the MCP resource **`vuln://datasources`** returning JSON metadata for all configured datasources.

## Install

Requires Go 1.27+ (or adjust `go.mod` as needed).

### One-line install (GitHub)

```bash
curl -fsSL https://raw.githubusercontent.com/lengoman/vuln-checker-mcp/main/install.sh | sh
```

Install into a custom directory:

```bash
curl -fsSL https://raw.githubusercontent.com/lengoman/vuln-checker-mcp/main/install.sh | sh -s -- --dir /usr/local/bin
```

Or using `INSTALL_DIR`:

```bash
INSTALL_DIR=/usr/local/bin curl -fsSL https://raw.githubusercontent.com/lengoman/vuln-checker-mcp/main/install.sh | sh
```

### From a local checkout

```bash
./install.sh
```

Or build manually:

```bash
go build -o vuln-checker-mcp .
```

## Usage

### Stdio Transport (default)

All logs go to `stderr` so `stdout` remains strictly clean for JSON-RPC messages.

```bash
./vuln-checker-mcp
```

### Streamable HTTP Transport

Exposes `/mcp` (stateless Streamable HTTP) and `/healthz`:

```bash
./vuln-checker-mcp --transport http --addr :8080 --timeout 30s
```

### Optional Environment Variables

- `NVD_API_KEY` — Raises NIST NVD API 2.0 rate limits from 5 req/30s to 50 req/30s and raises the per-call NVD enrichment cap from 5 to 30 CVEs.
- `GITHUB_TOKEN` — Raises GitHub Advisory REST API rate limits from 60 req/hr to 5,000 req/hr and enables direct GHSA queries on batches larger than 25 packages.

## MCP Client Configuration Examples

### Claude Desktop / Cursor / Antigravity (stdio)

```json
{
  "mcpServers": {
    "vuln-checker": {
      "command": "/absolute/path/to/vuln-checker-mcp",
      "args": ["--transport", "stdio"],
      "env": {
        "NVD_API_KEY": "",
        "GITHUB_TOKEN": ""
      }
    }
  }
}
```

### Streamable HTTP Client

```json
{
  "mcpServers": {
    "vuln-checker": {
      "url": "http://localhost:8080/mcp"
    }
  }
}
```

## Testing

```bash
go vet ./...
go test -v -race ./...
```
