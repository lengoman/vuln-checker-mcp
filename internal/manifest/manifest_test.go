package manifest

import (
	"os"
	"path/filepath"
	"testing"

	"vuln-checker-mcp/internal/model"
)

func findDep(deps []model.PackageQuery, name string) (model.PackageQuery, bool) {
	for _, d := range deps {
		if d.Name == name {
			return d, true
		}
	}
	return model.PackageQuery{}, false
}

func TestParseGoMod(t *testing.T) {
	content := `module example.com/app
go 1.24
require (
	github.com/gin-gonic/gin v1.9.0
	golang.org/x/net v0.10.0 // indirect
	example.com/local v0.0.0
)
replace example.com/local => ../local
replace golang.org/x/net v0.10.0 => golang.org/x/net v0.17.0
`
	res, err := ParseContent("go.mod", []byte(content), Options{})
	if err != nil {
		t.Fatalf("parse go.mod failed: %v", err)
	}
	if len(res.Dependencies) != 2 || res.UnpinnedSkipped != 1 {
		t.Fatalf("expected 2 deps + 1 skipped local replace, got %+v", res)
	}
	net, ok := findDep(res.Dependencies, "golang.org/x/net")
	if !ok || net.Version != "v0.17.0" || net.Direct == nil || *net.Direct {
		t.Fatalf("expected replaced indirect golang.org/x/net v0.17.0, got %+v", net)
	}
}

func TestParsePythonFormats(t *testing.T) {
	req := `
# comment
requests[security]==2.28.0 ; python_version >= "3.8"
Flask~=2.3.0
django
-r other.txt
`
	res, err := ParseContent("requirements.txt", []byte(req), Options{})
	if err != nil {
		t.Fatalf("requirements.txt failed: %v", err)
	}
	if len(res.Dependencies) != 2 || res.UnpinnedSkipped != 1 {
		t.Fatalf("unexpected requirements.txt result: %+v", res)
	}

	pyproj := `
[project]
dependencies = ["My_Pkg==1.2.3", "unpinned"]
[project.optional-dependencies]
dev = ["pytest>=7.4.0"]
`
	res, err = ParseContent("pyproject.toml", []byte(pyproj), Options{IncludeDev: true})
	if err != nil || len(res.Dependencies) != 2 {
		t.Fatalf("pyproject.toml failed: %+v, err=%v", res, err)
	}
	if _, ok := findDep(res.Dependencies, "my-pkg"); !ok {
		t.Fatalf("expected normalized my-pkg in %+v", res.Dependencies)
	}

	poetry := `
[[package]]
name = "requests"
version = "2.31.0"
category = "main"
[[package]]
name = "pytest"
version = "8.0.0"
category = "dev"
`
	res, err = ParseContent("poetry.lock", []byte(poetry), Options{IncludeDev: false})
	if err != nil || len(res.Dependencies) != 1 || res.Dependencies[0].Name != "requests" {
		t.Fatalf("poetry.lock failed: %+v, err=%v", res, err)
	}

	uv := `
[[package]]
name = "httpx"
version = "0.27.0"
`
	res, err = ParseContent("uv.lock", []byte(uv), Options{})
	if err != nil || len(res.Dependencies) != 1 || res.Dependencies[0].Name != "httpx" {
		t.Fatalf("uv.lock failed: %+v, err=%v", res, err)
	}
}

func TestParseJavaFormats(t *testing.T) {
	pom := `
<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>unresolved</artifactId>
      <version>${missing.ver}</version>
    </dependency>
  </dependencies>
</project>
`
	res, err := ParseContent("pom.xml", []byte(pom), Options{})
	if err != nil || len(res.Dependencies) != 1 || res.UnpinnedSkipped != 1 {
		t.Fatalf("pom.xml failed: %+v, err=%v", res, err)
	}
	if res.Dependencies[0].Name != "org.apache.logging.log4j:log4j-core" || res.Dependencies[0].Version != "2.14.1" {
		t.Fatalf("unexpected pom dep: %+v", res.Dependencies[0])
	}

	gradle := `
dependencies {
    implementation("org.springframework:spring-core:5.3.18")
    api group: 'com.fasterxml.jackson.core', name: 'jackson-databind', version: '2.13.0'
    testImplementation("junit:junit:4.13.2")
}
`
	res, err = ParseContent("build.gradle.kts", []byte(gradle), Options{IncludeDev: false})
	if err != nil || len(res.Dependencies) != 2 {
		t.Fatalf("build.gradle.kts failed: %+v, err=%v", res, err)
	}
}

func TestParseJavaScriptFormats(t *testing.T) {
	pkgJSON := `{"dependencies":{"lodash":"^4.17.20","local":"workspace:*"},"devDependencies":{"jest":"^29.0.0"}}`
	res, err := ParseContent("package.json", []byte(pkgJSON), Options{IncludeDev: false})
	if err != nil || len(res.Dependencies) != 1 || res.UnpinnedSkipped != 1 {
		t.Fatalf("package.json failed: %+v, err=%v", res, err)
	}

	lockV3 := `{
		"packages": {
			"": {"name": "app"},
			"node_modules/@scope/pkg": {"version": "1.2.3"},
			"node_modules/a/node_modules/lodash": {"version": "4.17.15"},
			"node_modules/eslint": {"version": "8.0.0", "dev": true}
		}
	}`
	res, err = ParseContent("package-lock.json", []byte(lockV3), Options{IncludeDev: false})
	if err != nil || len(res.Dependencies) != 2 {
		t.Fatalf("package-lock.json failed: %+v, err=%v", res, err)
	}
	if _, ok := findDep(res.Dependencies, "@scope/pkg"); !ok {
		t.Fatalf("missing scoped package in %+v", res.Dependencies)
	}

	yarn := `
lodash@^4.17.0:
  version "4.17.20"

"@scope/lib@npm:^2.0.0":
  version: 2.1.0
`
	res, err = ParseContent("yarn.lock", []byte(yarn), Options{})
	if err != nil || len(res.Dependencies) != 2 {
		t.Fatalf("yarn.lock failed: %+v, err=%v", res, err)
	}

	pnpm := `
packages:
  /@scope/pkg@1.0.0(react@18.0.0):
    resolution: {}
  lodash@4.17.21:
    resolution: {}
`
	res, err = ParseContent("pnpm-lock.yaml", []byte(pnpm), Options{})
	if err != nil || len(res.Dependencies) != 2 {
		t.Fatalf("pnpm-lock.yaml failed: %+v, err=%v", res, err)
	}
}

func TestParsePathPrefersLockfile(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"lodash":"^4.17.0"}}`), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "package-lock.json"), []byte(`{"packages":{"node_modules/lodash":{"version":"4.17.20"}}}`), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "node_modules", "ignored"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "node_modules", "ignored", "package.json"), []byte(`{"dependencies":{"evil":"1.0.0"}}`), 0o644)

	res, err := ParsePath(dir, Options{})
	if err != nil {
		t.Fatalf("ParsePath failed: %v", err)
	}
	if len(res.FilesScanned) != 1 || filepath.Base(res.FilesScanned[0]) != "package-lock.json" {
		t.Fatalf("expected only package-lock.json scanned, got %+v", res.FilesScanned)
	}
	if len(res.Dependencies) != 1 || res.Dependencies[0].Version != "4.17.20" {
		t.Fatalf("unexpected deps: %+v", res.Dependencies)
	}
}

func TestParseRustFormats(t *testing.T) {
	cargoLock := `
version = 3

[[package]]
name = "my-app"
version = "0.1.0"

[[package]]
name = "h2"
version = "0.4.15"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "custom-git"
version = "0.2.0"
source = "git+https://github.com/example/custom-git"
`
	res, err := ParseContent("Cargo.lock", []byte(cargoLock), Options{})
	if err != nil {
		t.Fatalf("Cargo.lock failed: %v", err)
	}
	if len(res.Dependencies) != 1 || res.Dependencies[0].Ecosystem != model.EcosystemRust || res.Dependencies[0].Name != "h2" || res.Dependencies[0].Version != "0.4.15" {
		t.Fatalf("unexpected Cargo.lock deps: %+v", res.Dependencies)
	}
	if res.UnpinnedSkipped != 1 {
		t.Fatalf("expected 1 skipped git dep, got %d (warnings=%+v)", res.UnpinnedSkipped, res.Warnings)
	}

	cargoTOML := `
[package]
name = "my-app"
version = "0.1.0"

[dependencies]
serde = "1.0.200"
my_h2 = { package = "h2", version = "=0.4.15" }
local_dep = { path = "../local" }
ws_dep = { workspace = true }
loose = "1.0"

[build-dependencies]
cc = "^1.0.90"

[dev-dependencies]
tokio-test = "0.4.4"

[workspace.dependencies]
anyhow = "1.0.86"

[target.'cfg(unix)'.dependencies]
libc = "0.2.155"

[target.'cfg(unix)'.dev-dependencies]
nix = "0.29.0"
`
	res, err = ParseContent("Cargo.toml", []byte(cargoTOML), Options{IncludeDev: false})
	if err != nil {
		t.Fatalf("Cargo.toml (no dev) failed: %v", err)
	}
	if len(res.Dependencies) != 5 || res.UnpinnedSkipped != 3 {
		t.Fatalf("expected 5 deps and 3 skipped, got %+v", res)
	}
	if d, ok := findDep(res.Dependencies, "h2"); !ok || d.Version != "0.4.15" {
		t.Fatalf("expected renamed h2@0.4.15, got %+v", res.Dependencies)
	}
	if _, ok := findDep(res.Dependencies, "tokio-test"); ok {
		t.Fatalf("did not expect dev dep tokio-test when IncludeDev=false")
	}

	resDev, err := ParseContent("Cargo.toml", []byte(cargoTOML), Options{IncludeDev: true})
	if err != nil {
		t.Fatalf("Cargo.toml (with dev) failed: %v", err)
	}
	if len(resDev.Dependencies) != 7 {
		t.Fatalf("expected 7 deps with IncludeDev=true, got %+v", resDev.Dependencies)
	}

	// Verify Cargo.lock is preferred over Cargo.toml in the same directory.
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte(cargoTOML), 0o644)
	_ = os.WriteFile(filepath.Join(dir, "Cargo.lock"), []byte(cargoLock), 0o644)
	dirRes, err := ParsePath(dir, Options{})
	if err != nil {
		t.Fatalf("ParsePath rust dir failed: %v", err)
	}
	if len(dirRes.FilesScanned) != 1 || filepath.Base(dirRes.FilesScanned[0]) != "Cargo.lock" {
		t.Fatalf("expected only Cargo.lock scanned, got %+v", dirRes.FilesScanned)
	}
}
