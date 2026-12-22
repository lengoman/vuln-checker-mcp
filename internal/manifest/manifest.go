package manifest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
	"golang.org/x/mod/modfile"
	"gopkg.in/yaml.v3"

	"vuln-checker-mcp/internal/model"
)

// ParseResult holds extracted dependencies and diagnostic metadata from one or more manifest files.
type ParseResult struct {
	FilesScanned    []string
	Dependencies    []model.PackageQuery
	UnpinnedSkipped int
	Warnings        []string
}

// Options configures manifest parsing behavior.
type Options struct {
	IncludeDev bool
}

var skipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"venv":         true,
	"target":       true,
	"build":        true,
	"dist":         true,
	"__pycache__":  true,
}

func boolPtr(b bool) *bool { return &b }

// ParsePath parses either a single manifest/lockfile or recursively discovers supported files in a directory.
// When a lockfile and manifest coexist in the same directory (e.g. package-lock.json + package.json),
// the lockfile is preferred so exact resolved versions are scanned without duplicates.
func ParsePath(path string, opts Options) (*ParseResult, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat %q: %w", path, err)
	}
	if !info.IsDir() {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", path, err)
		}
		res, err := ParseContent(filepath.Base(path), data, opts)
		if err != nil {
			return nil, fmt.Errorf("parse %q: %w", path, err)
		}
		res.FilesScanned = []string{path}
		return res, nil
	}

	dirFiles := make(map[string][]string)
	err = filepath.WalkDir(path, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if p != path && skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if isSupportedFile(d.Name()) {
			dir := filepath.Dir(p)
			dirFiles[dir] = append(dirFiles[dir], p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %q: %w", path, err)
	}

	dirs := make([]string, 0, len(dirFiles))
	for d := range dirFiles {
		dirs = append(dirs, d)
	}
	sort.Strings(dirs)

	combined := &ParseResult{}
	seenPkg := make(map[string]struct{})
	for _, d := range dirs {
		selected := filterPreferredFiles(dirFiles[d])
		sort.Strings(selected)
		for _, f := range selected {
			data, rerr := os.ReadFile(f)
			if rerr != nil {
				combined.Warnings = append(combined.Warnings, fmt.Sprintf("failed to read %s: %v", f, rerr))
				continue
			}
			res, perr := ParseContent(filepath.Base(f), data, opts)
			if perr != nil {
				combined.Warnings = append(combined.Warnings, fmt.Sprintf("failed to parse %s: %v", f, perr))
				continue
			}
			combined.FilesScanned = append(combined.FilesScanned, f)
			combined.UnpinnedSkipped += res.UnpinnedSkipped
			combined.Warnings = append(combined.Warnings, res.Warnings...)
			for _, dep := range res.Dependencies {
				k := dep.Key()
				if _, dup := seenPkg[k]; dup {
					continue
				}
				seenPkg[k] = struct{}{}
				combined.Dependencies = append(combined.Dependencies, dep)
			}
		}
	}
	return combined, nil
}

func isSupportedFile(base string) bool {
	lower := strings.ToLower(base)
	switch lower {
	case "go.mod", "cargo.toml", "cargo.lock", "pyproject.toml", "pipfile.lock", "poetry.lock", "uv.lock",
		"pom.xml", "build.gradle", "build.gradle.kts",
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml":
		return true
	}
	return strings.HasSuffix(lower, ".txt") && strings.Contains(lower, "requirements")
}

// filterPreferredFiles prefers lockfiles over looser manifests in the same directory.
func filterPreferredFiles(files []string) []string {
	hasJSLock := false
	hasPyLock := false
	hasCargoLock := false
	for _, f := range files {
		l := strings.ToLower(filepath.Base(f))
		if l == "package-lock.json" || l == "yarn.lock" || l == "pnpm-lock.yaml" {
			hasJSLock = true
		}
		if l == "poetry.lock" || l == "uv.lock" || l == "pipfile.lock" {
			hasPyLock = true
		}
		if l == "cargo.lock" {
			hasCargoLock = true
		}
	}
	out := make([]string, 0, len(files))
	for _, f := range files {
		l := strings.ToLower(filepath.Base(f))
		if hasJSLock && l == "package.json" {
			continue
		}
		if hasPyLock && l == "pyproject.toml" {
			continue
		}
		if hasCargoLock && l == "cargo.toml" {
			continue
		}
		out = append(out, f)
	}
	return out
}

// ParseContent parses manifest or lockfile content based on its filename.
func ParseContent(filename string, content []byte, opts Options) (*ParseResult, error) {
	base := strings.ToLower(filepath.Base(strings.TrimSpace(filename)))
	var (
		res *ParseResult
		err error
	)
	switch {
	case base == "go.mod":
		res, err = parseGoMod(content)
	case base == "cargo.lock":
		res, err = parseCargoLock(content)
	case base == "cargo.toml":
		res, err = parseCargoTOML(content, opts)
	case base == "pyproject.toml":
		res, err = parsePyProjectTOML(content, opts)
	case base == "pipfile.lock":
		res, err = parsePipfileLock(content, opts)
	case base == "poetry.lock":
		res, err = parsePoetryLock(content, opts)
	case base == "uv.lock":
		res, err = parseUVLock(content)
	case strings.HasSuffix(base, ".txt") && strings.Contains(base, "requirements"):
		res, err = parseRequirementsTxt(content)
	case base == "pom.xml":
		res, err = parsePomXML(content)
	case base == "build.gradle" || base == "build.gradle.kts":
		res, err = parseGradle(content, opts)
	case base == "package.json":
		res, err = parsePackageJSON(content, opts)
	case base == "package-lock.json":
		res, err = parsePackageLockJSON(content, opts)
	case base == "yarn.lock":
		res, err = parseYarnLock(content)
	case base == "pnpm-lock.yaml":
		res, err = parsePnpmLockYAML(content)
	default:
		return nil, fmt.Errorf("unsupported manifest/lockfile %q", filename)
	}
	if err != nil {
		return nil, err
	}
	res.FilesScanned = []string{filename}
	res.Dependencies = dedupeDeps(res.Dependencies)
	return res, nil
}

func dedupeDeps(deps []model.PackageQuery) []model.PackageQuery {
	seen := make(map[string]struct{}, len(deps))
	out := make([]model.PackageQuery, 0, len(deps))
	for _, d := range deps {
		k := d.Key()
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, d)
	}
	return out
}

// --- Go: go.mod ---

func parseGoMod(content []byte) (*ParseResult, error) {
	f, err := modfile.Parse("go.mod", content, nil)
	if err != nil {
		f, err = modfile.ParseLax("go.mod", content, nil)
		if err != nil {
			return nil, err
		}
	}

	replaces := make(map[string]struct {
		path    string
		version string
	})
	for _, rep := range f.Replace {
		key := rep.Old.Path
		if rep.Old.Version != "" {
			key += "@" + rep.Old.Version
		}
		replaces[key] = struct {
			path    string
			version string
		}{path: rep.New.Path, version: rep.New.Version}
	}

	res := &ParseResult{}
	for _, req := range f.Require {
		modPath := req.Mod.Path
		ver := req.Mod.Version
		if rep, ok := replaces[modPath+"@"+ver]; ok {
			if rep.version == "" {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped local replace for %s -> %s", modPath, rep.path))
				continue
			}
			modPath, ver = rep.path, rep.version
		} else if rep, ok := replaces[modPath]; ok {
			if rep.version == "" {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped local replace for %s -> %s", modPath, rep.path))
				continue
			}
			modPath, ver = rep.path, rep.version
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemGo,
			Name:      modPath,
			Version:   ver,
			Direct:    boolPtr(!req.Indirect),
		})
	}
	return res, nil
}

// --- Python: requirements.txt, pyproject.toml, Pipfile.lock, poetry.lock, uv.lock ---

var reqSpecRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(===|==|~=|>=|<=|>|<|!=)?\s*([^,\s;]*)`)

func parseRequirementsTxt(content []byte) (*ParseResult, error) {
	res := &ParseResult{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" || strings.HasPrefix(line, "-") || strings.HasPrefix(line, "git+") || strings.HasPrefix(line, "http://") || strings.HasPrefix(line, "https://") {
			continue
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		name, ver, pinned := parsePythonRequirement(line)
		if name == "" {
			continue
		}
		if !pinned {
			res.UnpinnedSkipped++
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped unpinned Python requirement: %s", line))
			continue
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemPython,
			Name:      model.NormalizePyPIName(name),
			Version:   ver,
			Direct:    boolPtr(true),
		})
	}
	return res, scanner.Err()
}

func parsePythonRequirement(spec string) (name, version string, pinned bool) {
	spec = strings.TrimSpace(spec)
	if idx := strings.Index(spec, ";"); idx >= 0 {
		spec = strings.TrimSpace(spec[:idx])
	}
	m := reqSpecRE.FindStringSubmatch(spec)
	if len(m) < 4 {
		return "", "", false
	}
	name = m[1]
	op := m[2]
	ver := strings.TrimSpace(m[3])
	switch op {
	case "==", "===", "~=", ">=":
		if ver == "" || strings.Contains(ver, "*") {
			return name, "", false
		}
		return name, ver, true
	default:
		return name, "", false
	}
}

func parsePyProjectTOML(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Project struct {
			Dependencies         []string            `toml:"dependencies"`
			OptionalDependencies map[string][]string `toml:"optional-dependencies"`
		} `toml:"project"`
		Tool struct {
			Poetry struct {
				Dependencies map[string]any `toml:"dependencies"`
				Group        map[string]struct {
					Dependencies map[string]any `toml:"dependencies"`
				} `toml:"group"`
			} `toml:"poetry"`
		} `toml:"tool"`
	}
	if _, err := toml.Decode(string(content), &doc); err != nil {
		return nil, err
	}

	res := &ParseResult{}
	addPEP621 := func(specs []string) {
		for _, spec := range specs {
			name, ver, pinned := parsePythonRequirement(spec)
			if name == "" {
				continue
			}
			if !pinned {
				res.UnpinnedSkipped++
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemPython,
				Name:      model.NormalizePyPIName(name),
				Version:   ver,
				Direct:    boolPtr(true),
			})
		}
	}
	addPEP621(doc.Project.Dependencies)
	if opts.IncludeDev {
		for _, specs := range doc.Project.OptionalDependencies {
			addPEP621(specs)
		}
	}

	addPoetryMap := func(deps map[string]any) {
		for name, rawVal := range deps {
			if strings.EqualFold(name, "python") {
				continue
			}
			rawVer := ""
			switch v := rawVal.(type) {
			case string:
				rawVer = v
			case map[string]any:
				if vs, ok := v["version"].(string); ok {
					rawVer = vs
				}
			}
			ver := cleanLooseVersion(rawVer)
			if ver == "" {
				res.UnpinnedSkipped++
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemPython,
				Name:      model.NormalizePyPIName(name),
				Version:   ver,
				Direct:    boolPtr(true),
			})
		}
	}
	addPoetryMap(doc.Tool.Poetry.Dependencies)
	if opts.IncludeDev {
		for _, g := range doc.Tool.Poetry.Group {
			addPoetryMap(g.Dependencies)
		}
	}
	return res, nil
}

func parsePipfileLock(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil, err
	}
	res := &ParseResult{}
	add := func(m map[string]struct {
		Version string `json:"version"`
	}) {
		for name, entry := range m {
			ver := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(entry.Version), "==="), "==")
			if ver == "" {
				res.UnpinnedSkipped++
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemPython,
				Name:      model.NormalizePyPIName(name),
				Version:   ver,
			})
		}
	}
	add(doc.Default)
	if opts.IncludeDev {
		add(doc.Develop)
	}
	return res, nil
}

func parsePoetryLock(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Package []struct {
			Name     string `toml:"name"`
			Version  string `toml:"version"`
			Category string `toml:"category"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(content), &doc); err != nil {
		return nil, err
	}
	res := &ParseResult{}
	for _, p := range doc.Package {
		if !opts.IncludeDev && strings.EqualFold(p.Category, "dev") {
			continue
		}
		if p.Name == "" || p.Version == "" {
			continue
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemPython,
			Name:      model.NormalizePyPIName(p.Name),
			Version:   strings.TrimSpace(p.Version),
		})
	}
	return res, nil
}

func parseUVLock(content []byte) (*ParseResult, error) {
	var doc struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(content), &doc); err != nil {
		return nil, err
	}
	res := &ParseResult{}
	for _, p := range doc.Package {
		if p.Name == "" || p.Version == "" {
			continue
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemPython,
			Name:      model.NormalizePyPIName(p.Name),
			Version:   strings.TrimSpace(p.Version),
		})
	}
	return res, nil
}

// --- Java: pom.xml, build.gradle, build.gradle.kts ---

type pomProject struct {
	Properties struct {
		Entries []pomProperty `xml:",any"`
	} `xml:"properties"`
	Dependencies struct {
		Dependency []pomDependency `xml:"dependency"`
	} `xml:"dependencies"`
	DependencyManagement struct {
		Dependencies struct {
			Dependency []pomDependency `xml:"dependency"`
		} `xml:"dependencies"`
	} `xml:"dependencyManagement"`
	Parent struct {
		Version string `xml:"version"`
	} `xml:"parent"`
	Version string `xml:"version"`
}

type pomProperty struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
}

var mavenPropRE = regexp.MustCompile(`\$\{([^}]+)\}`)

func parsePomXML(content []byte) (*ParseResult, error) {
	var proj pomProject
	if err := xml.Unmarshal(content, &proj); err != nil {
		return nil, err
	}
	props := make(map[string]string, len(proj.Properties.Entries)+2)
	for _, e := range proj.Properties.Entries {
		props[strings.TrimSpace(e.XMLName.Local)] = strings.TrimSpace(e.Value)
	}
	if proj.Version != "" {
		props["project.version"] = strings.TrimSpace(proj.Version)
	} else if proj.Parent.Version != "" {
		props["project.version"] = strings.TrimSpace(proj.Parent.Version)
	}

	interp := func(s string) string {
		s = strings.TrimSpace(s)
		return mavenPropRE.ReplaceAllStringFunc(s, func(match string) string {
			sub := mavenPropRE.FindStringSubmatch(match)
			if len(sub) == 2 {
				if val, ok := props[sub[1]]; ok && val != "" {
					return val
				}
			}
			return match
		})
	}

	res := &ParseResult{}
	addDeps := func(list []pomDependency, direct bool) {
		for _, d := range list {
			g := interp(d.GroupID)
			a := interp(d.ArtifactID)
			v := interp(d.Version)
			if g == "" || a == "" {
				continue
			}
			if v == "" || strings.Contains(v, "${") || strings.Contains(g, "${") || strings.Contains(a, "${") {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped Maven dependency with unresolved version: %s:%s:%s", g, a, v))
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemJava,
				Name:      g + ":" + a,
				Version:   v,
				Direct:    boolPtr(direct),
			})
		}
	}
	addDeps(proj.Dependencies.Dependency, true)
	addDeps(proj.DependencyManagement.Dependencies.Dependency, false)
	return res, nil
}

var (
	gradleStringRE = regexp.MustCompile(`(?m)\b(implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly|annotationProcessor|compile|runtime)\s*\(?\s*['"]([^'":\s]+):([^'":\s]+):([^'":\s]+)['"]`)
	gradleMapRE    = regexp.MustCompile(`(?m)\b(implementation|api|compileOnly|runtimeOnly|testImplementation|testCompileOnly|testRuntimeOnly)\s*\(?\s*group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*name\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*version\s*[:=]\s*['"]([^'"]+)['"]`)
)

func parseGradle(content []byte, opts Options) (*ParseResult, error) {
	text := string(content)
	res := &ParseResult{}
	addMatch := func(cfg, g, a, v string) {
		if !opts.IncludeDev && strings.HasPrefix(strings.ToLower(cfg), "test") {
			return
		}
		if strings.Contains(v, "$") {
			res.UnpinnedSkipped++
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped Gradle dependency with unresolved version: %s:%s:%s", g, a, v))
			return
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemJava,
			Name:      strings.TrimSpace(g) + ":" + strings.TrimSpace(a),
			Version:   strings.TrimSpace(v),
			Direct:    boolPtr(true),
		})
	}
	for _, m := range gradleStringRE.FindAllStringSubmatch(text, -1) {
		addMatch(m[1], m[2], m[3], m[4])
	}
	for _, m := range gradleMapRE.FindAllStringSubmatch(text, -1) {
		addMatch(m[1], m[2], m[3], m[4])
	}
	return res, nil
}

// --- JavaScript: package.json, package-lock.json, yarn.lock, pnpm-lock.yaml ---

var semverExtractRE = regexp.MustCompile(`\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?`)

func cleanLooseVersion(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || s == "*" || strings.EqualFold(s, "latest") {
		return ""
	}
	for _, prefix := range []string{"workspace:", "file:", "link:", "git+", "git://", "http://", "https://", "npm:"} {
		if strings.HasPrefix(strings.ToLower(s), prefix) {
			return ""
		}
	}
	if m := semverExtractRE.FindString(s); m != "" {
		return m
	}
	return ""
}

func parsePackageJSON(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Dependencies         map[string]string `json:"dependencies"`
		DevDependencies      map[string]string `json:"devDependencies"`
		OptionalDependencies map[string]string `json:"optionalDependencies"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil, err
	}
	res := &ParseResult{}
	add := func(m map[string]string) {
		for name, rawVer := range m {
			ver := cleanLooseVersion(rawVer)
			if ver == "" {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped non-pinned npm dependency: %s@%s", name, rawVer))
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemJavaScript,
				Name:      strings.TrimSpace(name),
				Version:   ver,
				Direct:    boolPtr(true),
			})
		}
	}
	add(doc.Dependencies)
	add(doc.OptionalDependencies)
	if opts.IncludeDev {
		add(doc.DevDependencies)
	}
	return res, nil
}

type npmLockV1Dep struct {
	Version      string                  `json:"version"`
	Dev          bool                    `json:"dev"`
	Dependencies map[string]npmLockV1Dep `json:"dependencies"`
}

func parsePackageLockJSON(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Packages map[string]struct {
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
			Link    bool   `json:"link"`
		} `json:"packages"`
		Dependencies map[string]npmLockV1Dep `json:"dependencies"`
	}
	if err := json.Unmarshal(content, &doc); err != nil {
		return nil, err
	}

	res := &ParseResult{}
	if len(doc.Packages) > 0 {
		for path, info := range doc.Packages {
			if path == "" || info.Link || info.Version == "" {
				continue
			}
			if !opts.IncludeDev && info.Dev {
				continue
			}
			idx := strings.LastIndex(path, "node_modules/")
			if idx < 0 {
				continue
			}
			name := path[idx+len("node_modules/"):]
			if name == "" {
				continue
			}
			isDirect := strings.Count(path, "node_modules/") == 1
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemJavaScript,
				Name:      name,
				Version:   strings.TrimSpace(info.Version),
				Direct:    boolPtr(isDirect),
			})
		}
		return res, nil
	}

	// Fallback for package-lock.json v1 recursive dependencies tree.
	var walk func(m map[string]npmLockV1Dep, depth int)
	walk = func(m map[string]npmLockV1Dep, depth int) {
		for name, info := range m {
			if !opts.IncludeDev && info.Dev {
				continue
			}
			if info.Version != "" {
				res.Dependencies = append(res.Dependencies, model.PackageQuery{
					Ecosystem: model.EcosystemJavaScript,
					Name:      name,
					Version:   strings.TrimSpace(info.Version),
					Direct:    boolPtr(depth == 0),
				})
			}
			if len(info.Dependencies) > 0 {
				walk(info.Dependencies, depth+1)
			}
		}
	}
	walk(doc.Dependencies, 0)
	return res, nil
}

func parseYarnLock(content []byte) (*ParseResult, error) {
	res := &ParseResult{}
	scanner := bufio.NewScanner(bytes.NewReader(content))
	var currentNames []string
	for scanner.Scan() {
		line := scanner.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || strings.HasPrefix(trimmed, "__metadata:") {
			continue
		}
		if !strings.HasPrefix(line, " ") && !strings.HasPrefix(line, "\t") && strings.HasSuffix(trimmed, ":") {
			header := strings.TrimSuffix(trimmed, ":")
			parts := strings.Split(header, ",")
			currentNames = currentNames[:0]
			for _, p := range parts {
				name := extractYarnPkgName(p)
				if name != "" {
					currentNames = append(currentNames, name)
				}
			}
			continue
		}
		if len(currentNames) > 0 && (strings.HasPrefix(trimmed, "version ") || strings.HasPrefix(trimmed, "version:")) {
			ver := strings.TrimPrefix(trimmed, "version:")
			ver = strings.TrimPrefix(ver, "version ")
			ver = strings.Trim(strings.TrimSpace(ver), `"'`)
			if ver != "" {
				for _, n := range currentNames {
					res.Dependencies = append(res.Dependencies, model.PackageQuery{
						Ecosystem: model.EcosystemJavaScript,
						Name:      n,
						Version:   ver,
					})
				}
			}
			currentNames = currentNames[:0]
		}
	}
	return res, scanner.Err()
}

func extractYarnPkgName(spec string) string {
	s := strings.Trim(strings.TrimSpace(spec), `"'`)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "@") {
		idx := strings.Index(s[1:], "@")
		if idx < 0 {
			return s
		}
		return s[:idx+1]
	}
	idx := strings.Index(s, "@")
	if idx < 0 {
		return s
	}
	return s[:idx]
}

func parsePnpmLockYAML(content []byte) (*ParseResult, error) {
	var doc struct {
		Packages map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(content, &doc); err != nil {
		return nil, err
	}
	res := &ParseResult{}
	for key := range doc.Packages {
		name, ver := parsePnpmPackageKey(key)
		if name == "" || ver == "" {
			continue
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemJavaScript,
			Name:      name,
			Version:   ver,
		})
	}
	return res, nil
}

// parsePnpmPackageKey parses pnpm v6 ("/@scope/pkg@1.2.3(peer)") and v9 ("@scope/pkg@1.2.3") keys.
func parsePnpmPackageKey(key string) (name, version string) {
	k := strings.TrimPrefix(strings.TrimSpace(key), "/")
	if idx := strings.Index(k, "("); idx >= 0 {
		k = k[:idx]
	}
	if strings.HasPrefix(k, "@") {
		idx := strings.Index(k[1:], "@")
		if idx < 0 {
			return "", ""
		}
		name = k[:idx+1]
		version = k[idx+2:]
	} else {
		idx := strings.Index(k, "@")
		if idx < 0 {
			return "", ""
		}
		name = k[:idx]
		version = k[idx+1:]
	}
	// pnpm v6 sometimes used "/" between name and version for non-scoped packages ("lodash/4.17.21").
	if version == "" {
		if lastSlash := strings.LastIndex(name, "/"); lastSlash > 0 {
			version = name[lastSlash+1:]
			name = name[:lastSlash]
		}
	}
	return strings.TrimSpace(name), strings.TrimSpace(version)
}

// --- Rust: Cargo.lock, Cargo.toml ---

func parseCargoLock(content []byte) (*ParseResult, error) {
	var doc struct {
		Package []struct {
			Name    string `toml:"name"`
			Version string `toml:"version"`
			Source  string `toml:"source"`
		} `toml:"package"`
	}
	if _, err := toml.Decode(string(content), &doc); err != nil {
		return nil, err
	}

	res := &ParseResult{}
	for _, p := range doc.Package {
		name := strings.TrimSpace(p.Name)
		ver := strings.TrimSpace(p.Version)
		src := strings.TrimSpace(p.Source)
		if name == "" || ver == "" {
			continue
		}
		// Silently skip local workspace crates (empty source).
		if src == "" {
			continue
		}
		// Skip non-registry sources (e.g. git+https://...) with a warning.
		if !strings.HasPrefix(src, "registry+") {
			res.UnpinnedSkipped++
			res.Warnings = append(res.Warnings, fmt.Sprintf("skipped non-registry Cargo.lock dependency: %s@%s (%s)", name, ver, src))
			continue
		}
		res.Dependencies = append(res.Dependencies, model.PackageQuery{
			Ecosystem: model.EcosystemRust,
			Name:      name,
			Version:   ver,
		})
	}
	return res, nil
}

func parseCargoTOML(content []byte, opts Options) (*ParseResult, error) {
	var doc struct {
		Dependencies      map[string]any `toml:"dependencies"`
		BuildDependencies map[string]any `toml:"build-dependencies"`
		DevDependencies   map[string]any `toml:"dev-dependencies"`
		Workspace         struct {
			Dependencies map[string]any `toml:"dependencies"`
		} `toml:"workspace"`
		Target map[string]struct {
			Dependencies      map[string]any `toml:"dependencies"`
			BuildDependencies map[string]any `toml:"build-dependencies"`
			DevDependencies   map[string]any `toml:"dev-dependencies"`
		} `toml:"target"`
	}
	if _, err := toml.Decode(string(content), &doc); err != nil {
		return nil, err
	}

	res := &ParseResult{}
	addMap := func(deps map[string]any, direct bool) {
		for key, rawVal := range deps {
			name := strings.TrimSpace(key)
			rawVer := ""
			skipReason := ""

			switch v := rawVal.(type) {
			case string:
				rawVer = strings.TrimSpace(v)
			case map[string]any:
				if pkgAlias, ok := v["package"].(string); ok && strings.TrimSpace(pkgAlias) != "" {
					name = strings.TrimSpace(pkgAlias)
				}
				if ws, ok := v["workspace"].(bool); ok && ws {
					skipReason = "workspace inheritance"
				} else if _, hasPath := v["path"]; hasPath {
					skipReason = "local path dependency"
				} else if _, hasGit := v["git"]; hasGit {
					skipReason = "git dependency"
				} else if vs, ok := v["version"].(string); ok {
					rawVer = strings.TrimSpace(vs)
				}
			default:
				continue
			}

			if skipReason != "" {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped Cargo.toml dependency %s (%s)", name, skipReason))
				continue
			}

			ver := cleanLooseVersion(rawVer)
			if ver == "" {
				res.UnpinnedSkipped++
				res.Warnings = append(res.Warnings, fmt.Sprintf("skipped non-pinned Cargo.toml dependency: %s = %q", name, rawVer))
				continue
			}
			res.Dependencies = append(res.Dependencies, model.PackageQuery{
				Ecosystem: model.EcosystemRust,
				Name:      name,
				Version:   ver,
				Direct:    boolPtr(direct),
			})
		}
	}

	addMap(doc.Dependencies, true)
	addMap(doc.BuildDependencies, true)
	addMap(doc.Workspace.Dependencies, true)
	if opts.IncludeDev {
		addMap(doc.DevDependencies, true)
	}
	for _, target := range doc.Target {
		addMap(target.Dependencies, true)
		addMap(target.BuildDependencies, true)
		if opts.IncludeDev {
			addMap(target.DevDependencies, true)
		}
	}
	return res, nil
}
