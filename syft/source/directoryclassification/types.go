package directoryclassification

import (
	"fmt"
	"strings"
)

// Type is the stable category assigned to a source directory.
type Type string

const (
	// TypeUnknown means no reliable directory-type rule matched.
	TypeUnknown Type = "unknown"

	// TypeReleaseArtifact is a directory containing published or distributable output.
	TypeReleaseArtifact Type = "release-artifact"

	// TypeBuildCache is a generated build, dependency, or tool cache directory.
	TypeBuildCache Type = "build-cache"

	// TypeTestFixture is a directory containing test data, fixtures, or mocks.
	TypeTestFixture Type = "test-fixture"
)

// Decision describes whether a directory is counted during collection.
type Decision string

const (
	DecisionInclude Decision = "include"
	DecisionExclude Decision = "exclude"
)

// Reason is one rule or resolution signal supporting a classification.
type Reason struct {
	Code   string `json:"code"`
	Type   Type   `json:"type"`
	Scope  string `json:"scope,omitempty"`
	Match  string `json:"match,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Record is one row in the required directory-type decision table.
type Record struct {
	Path           string   `json:"path"`
	RelativePath   string   `json:"relative_path,omitempty"`
	RealPath       string   `json:"real_path,omitempty"`
	LinkTarget     string   `json:"link_target,omitempty"`
	Symlink        bool     `json:"symlink"`
	Types          []Type   `json:"types"`
	PrimaryType    Type     `json:"primary_type"`
	Reasons        []Reason `json:"reasons"`
	Included       bool     `json:"included"`
	Decision       Decision `json:"decision"`
	PolicyRevision uint64   `json:"policy_revision"`
}

// Stats contains aggregate counts for a classification table.
type Stats struct {
	Total        int          `json:"total"`
	Included     int          `json:"included"`
	Excluded     int          `json:"excluded"`
	ByType       map[Type]int `json:"by_type"`
	MultiType    int          `json:"multi_type"`
	SymlinkCount int          `json:"symlink_count"`
}

// ParseType parses a stable type ID or a common localized alias.
func ParseType(value string) (Type, error) {
	switch normalizeTypeToken(value) {
	case "", "unknown", "unclassified", "未知", "未分类":
		return TypeUnknown, nil
	case "release", "releaseartifact", "releaseartifacts", "releaseartifactdir", "releaseartifactsdir", "dist", "distribution", "发布产物", "发布物", "产物":
		return TypeReleaseArtifact, nil
	case "cache", "buildcache", "buildcaches", "buildcachedir", "构建缓存", "缓存", "缓存目录":
		return TypeBuildCache, nil
	case "fixture", "fixtures", "testfixture", "testfixtures", "testdata", "测试夹具", "夹具", "测试数据", "测试固件":
		return TypeTestFixture, nil
	default:
		return "", fmt.Errorf("unknown directory type %q", value)
	}
}

// DisplayName returns the human-readable category label used in reports.
func (t Type) DisplayName() string {
	switch t {
	case TypeReleaseArtifact:
		return "发布产物"
	case TypeBuildCache:
		return "构建缓存"
	case TypeTestFixture:
		return "测试夹具"
	case TypeUnknown:
		return "未知"
	default:
		return string(t)
	}
}

func normalizeTypeToken(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, replacement := range []string{"-", "_", " ", "."} {
		value = strings.ReplaceAll(value, replacement, "")
	}
	return value
}

func uniqueTypes(types []Type) []Type {
	seen := make(map[Type]struct{}, len(types))
	out := make([]Type, 0, len(types))
	for _, typ := range types {
		if typ == "" {
			continue
		}
		if _, ok := seen[typ]; ok {
			continue
		}
		seen[typ] = struct{}{}
		out = append(out, typ)
	}
	return out
}

func typeRank(typ Type) int {
	switch typ {
	case TypeBuildCache:
		return 3
	case TypeTestFixture:
		return 2
	case TypeReleaseArtifact:
		return 1
	case TypeUnknown:
		return 0
	default:
		return 0
	}
}
