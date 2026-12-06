package directoryclassification

import (
	"path/filepath"
	"strings"
)

// Rule describes deterministic lexical evidence for a directory role.
type Rule struct {
	ID           string
	Type         Type
	Priority     int
	Names        []string
	Prefixes     []string
	Suffixes     []string
	Tokens       []string
	PathSuffixes [][]string
	Description  string
}

type compiledRule struct {
	rule         Rule
	names        map[string]struct{}
	prefixes     []string
	suffixes     []string
	tokens       map[string]struct{}
	pathSuffixes [][]string
}

type ruleSet struct {
	rules []compiledRule
}

func compileRules(rules []Rule) *ruleSet {
	compiled := make([]compiledRule, 0, len(rules))
	for _, rule := range rules {
		cr := compiledRule{
			rule:         rule,
			names:        make(map[string]struct{}, len(rule.Names)),
			prefixes:     make([]string, 0, len(rule.Prefixes)),
			suffixes:     make([]string, 0, len(rule.Suffixes)),
			tokens:       make(map[string]struct{}, len(rule.Tokens)),
			pathSuffixes: append([][]string(nil), rule.PathSuffixes...),
		}
		for _, name := range rule.Names {
			cr.names[strings.ToLower(name)] = struct{}{}
		}
		for _, prefix := range rule.Prefixes {
			cr.prefixes = append(cr.prefixes, strings.ToLower(prefix))
		}
		for _, suffix := range rule.Suffixes {
			cr.suffixes = append(cr.suffixes, strings.ToLower(suffix))
		}
		for _, token := range rule.Tokens {
			cr.tokens[normalizeTypeToken(token)] = struct{}{}
		}
		compiled = append(compiled, cr)
	}
	return &ruleSet{rules: compiled}
}

func (rs *ruleSet) matches(segments []string, scope string) []Reason {
	if rs == nil || len(segments) == 0 {
		return nil
	}
	base := segments[len(segments)-1]
	lowerBase := strings.ToLower(base)
	baseTokens := tokenSet(base)

	reasons := make([]Reason, 0, len(rs.rules))
	for _, cr := range rs.rules {
		var evidence []string
		matchTarget := base

		if _, ok := cr.names[lowerBase]; ok {
			evidence = append(evidence, "exact directory name")
		}
		for _, prefix := range cr.prefixes {
			if strings.HasPrefix(lowerBase, prefix) {
				evidence = append(evidence, "name prefix "+prefix)
				break
			}
		}
		for _, suffix := range cr.suffixes {
			if strings.HasSuffix(lowerBase, suffix) {
				evidence = append(evidence, "name suffix "+suffix)
				break
			}
		}
		for token := range baseTokens {
			if _, ok := cr.tokens[normalizeTypeToken(token)]; ok {
				evidence = append(evidence, "name token "+token)
				break
			}
		}
		for _, suffixPath := range cr.pathSuffixes {
			if hasPathSuffix(segments, suffixPath) {
				matchTarget = strings.Join(suffixPath, "/")
				evidence = append(evidence, "path suffix "+matchTarget)
				break
			}
		}

		if len(evidence) == 0 {
			continue
		}
		reasons = append(reasons, Reason{
			Code:   cr.rule.ID,
			Type:   cr.rule.Type,
			Scope:  scope,
			Match:  matchTarget,
			Detail: strings.Join(evidence, "; "),
		})
	}
	return reasons
}

func hasPathSuffix(segments []string, suffix []string) bool {
	if len(suffix) == 0 || len(segments) < len(suffix) {
		return false
	}
	start := len(segments) - len(suffix)
	for i, part := range suffix {
		if !strings.EqualFold(segments[start+i], part) {
			return false
		}
	}
	return true
}

func splitPath(path string) []string {
	path = filepath.ToSlash(path)
	if path == "" {
		return nil
	}
	parts := strings.Split(path, "/")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		out = append(out, part)
	}
	return out
}

func tokenSet(value string) map[string]struct{} {
	fields := strings.FieldsFunc(value, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	out := make(map[string]struct{}, len(fields))
	for _, field := range fields {
		if field != "" {
			out[field] = struct{}{}
		}
	}
	return out
}

// DefaultRules returns the built-in deterministic directory rules.
func DefaultRules() []Rule {
	return []Rule{
		{
			ID:          "release.distribution",
			Type:        TypeReleaseArtifact,
			Priority:    100,
			Names:       []string{"dist", "distribution", "dist-dir", "distdir", "发布产物", "产物"},
			Tokens:      []string{"dist", "release", "artifact"},
			Description: "conventional distribution or release output directory",
		},
		{
			ID:       "release.release",
			Type:     TypeReleaseArtifact,
			Priority: 110,
			Names:    []string{"release", "releases", "release-dir", "release-artifact", "release-artifacts", "release-output", "发布物"},
			Tokens:   []string{"release", "releases"},
			PathSuffixes: [][]string{
				{"target", "release"},
				{"build", "release"},
				{"build", "Release"},
			},
			Description: "directory containing a named release",
		},
		{
			ID:          "release.artifacts",
			Type:        TypeReleaseArtifact,
			Priority:    105,
			Names:       []string{"artifact", "artifacts", "build-artifact", "build-artifacts", "release-artifacts"},
			Tokens:      []string{"artifact", "artifacts"},
			Description: "build or release artifact collection",
		},
		{
			ID:          "release.output",
			Type:        TypeReleaseArtifact,
			Priority:    90,
			Names:       []string{"out", "output", "outputs", "build-output", "build-out", "build_output", "buildout", "publish", "published", "public"},
			Tokens:      []string{"output", "publish", "public"},
			Description: "generated publish or build output directory",
		},
		{
			ID:          "release.binaries",
			Type:        TypeReleaseArtifact,
			Priority:    40,
			Names:       []string{"bin", "binary", "binaries", "dist-packages"},
			Tokens:      []string{"bin", "binary", "binaries"},
			Description: "compiled executable output or installed binaries",
		},
		{
			ID:          "cache.generic",
			Type:        TypeBuildCache,
			Priority:    120,
			Names:       []string{"cache", "caches", ".cache", "cache-dir", "cached", "cachefiles", "build-cache", "buildcache", "build_cache", "构建缓存", "缓存", "缓存目录"},
			Tokens:      []string{"cache", "caches"},
			Suffixes:    []string{".cache", "-cache", "_cache"},
			Description: "generic cache directory",
		},
		{
			ID:       "cache.build-systems",
			Type:     TypeBuildCache,
			Priority: 115,
			Names: []string{
				"build", "builds", ".build", "target", ".gradle", ".m2", ".cargo", ".rustup",
				"CMakeFiles", "ccache", ".ccache", "cmake-build", ".terraform",
			},
			Prefixes:    []string{"cmake-build-"},
			Tokens:      []string{"build", "target", "gradle", "cargo", "ccache"},
			Description: "build system output and local tool cache",
		},
		{
			ID:       "cache.package-managers",
			Type:     TypeBuildCache,
			Priority: 125,
			Names: []string{
				"node_modules", "bower_components", "jspm_packages",
				".npm", ".pnpm-store", ".pnpm", ".yarn", ".bun", ".deno",
				".nuget", ".dotnet", ".bundle",
				"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache",
				".pytype", ".ipynb_checkpoints", ".tox", ".nox",
				".venv", "venv", ".virtualenv", "virtualenv",
				".next", ".nuxt", ".svelte-kit", ".parcel-cache", ".turbo",
				".webpack", ".vite", ".rollup.cache",
			},
			Tokens:      []string{"node", "modules", "node_modules", "pycache", "pytest", "mypy", "ruff", "venv", "cache"},
			Description: "package manager, language, or framework cache",
		},
		{
			ID:       "fixture.standard",
			Type:     TypeTestFixture,
			Priority: 130,
			Names: []string{
				"testdata", "test-data", "test_data", "testfixtures", "test-fixtures", "test_fixtures",
				"testfixture", "test-fixture", "test_fixture", "fixtures", "fixture", "__fixtures__",
				"fixture-data", "fixture_data", "mock", "mocks", "__mocks__",
				"mockdata", "mock-data", "mock_data", "stub", "stubs",
				"测试夹具", "夹具", "测试数据", "测试固件",
			},
			Tokens:      []string{"testdata", "fixture", "fixtures", "mock", "mocks", "stub", "stubs"},
			Description: "conventional test fixture or mock directory",
		},
		{
			ID:       "fixture.test-resources",
			Type:     TypeTestFixture,
			Priority: 125,
			Names:    []string{"test-resources", "testresources", "test-data-resources"},
			PathSuffixes: [][]string{
				{"src", "test", "resources"},
				{"src", "test", "data"},
				{"test", "resources"},
				{"tests", "resources"},
				{"test", "data"},
				{"tests", "data"},
				{"test", "fixtures"},
				{"tests", "fixtures"},
				{"spec", "fixtures"},
			},
			Description: "test resource or fixture location",
		},
	}
}
