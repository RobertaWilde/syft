package directoryclassification

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestClassifier_UnknownDirectoryBoundary(t *testing.T) {
	classifier := NewClassifier(DefaultPolicy())
	unknownPath := filepath.Join(t.TempDir(), "src", "internal", "plain-package")

	record := classifier.Classify(unknownPath)

	assert.Equal(t, []Type{TypeUnknown}, record.Types)
	assert.Equal(t, TypeUnknown, record.PrimaryType)
	assert.True(t, record.Included)
	assert.Equal(t, DecisionInclude, record.Decision)
	require.NotEmpty(t, record.Reasons)
	assert.Equal(t, "default.unknown", record.Reasons[0].Code)

	strict := NewClassifier(NewPolicy(nil, false))
	strictRecord := strict.Classify(unknownPath)

	assert.False(t, strictRecord.Included)
	assert.Equal(t, DecisionExclude, strictRecord.Decision)
	assert.Equal(t, TypeUnknown, strictRecord.PrimaryType)

	explicitUnknown := NewClassifier(NewPolicy([]Type{TypeUnknown}, true))
	explicitRecord := explicitUnknown.Classify(unknownPath)
	assert.False(t, explicitRecord.Included)
	assert.Equal(t, DecisionExclude, explicitRecord.Decision)
}

func TestClassifier_MultipleTypesOnOneDirectory(t *testing.T) {
	tests := []struct {
		name     string
		path     string
		types    []Type
		included bool
	}{
		{
			name:     "cache and fixture tokens",
			path:     "/scan/cache-fixtures",
			types:    []Type{TypeBuildCache, TypeTestFixture},
			included: false,
		},
		{
			name:     "release output under cache-like name",
			path:     "/scan/dist-cache",
			types:    []Type{TypeReleaseArtifact, TypeBuildCache},
			included: false,
		},
		{
			name:     "fixture copy of release distribution",
			path:     "/scan/testdata-dist",
			types:    []Type{TypeTestFixture, TypeReleaseArtifact},
			included: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			record := NewClassifier(DefaultPolicy()).Classify(tt.path)

			assert.ElementsMatch(t, tt.types, record.Types)
			assert.GreaterOrEqual(t, len(record.Reasons), len(tt.types))
			assert.Equal(t, tt.included, record.Included)
			assert.NotEmpty(t, record.PrimaryType)

			reasonTypes := make(map[Type]struct{}, len(record.Reasons))
			for _, reason := range record.Reasons {
				reasonTypes[reason.Type] = struct{}{}
			}
			for _, typ := range tt.types {
				assert.Contains(t, reasonTypes, typ)
			}
		})
	}
}

func TestClassifier_SymlinkPointsToCache(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require privileges or developer mode on Windows")
	}
	work := t.TempDir()
	cacheTarget := filepath.Join(work, "outside-cache-dir")
	require.NoError(t, os.MkdirAll(cacheTarget, 0o755))

	link := filepath.Join(work, "link-to-cache")
	require.NoError(t, os.Symlink(cacheTarget, link))
	info, err := os.Lstat(link)
	require.NoError(t, err)

	record := NewClassifier(DefaultPolicy()).ClassifyEntry(link, info)

	assert.True(t, record.Symlink)
	assert.Equal(t, cacheTarget, record.RealPath)
	assert.Contains(t, record.Types, TypeBuildCache)
	assert.False(t, record.Included)
	assert.Equal(t, DecisionExclude, record.Decision)
	assert.Contains(t, record.LinkTarget, "outside-cache-dir")

	reasonCodes := make([]string, 0, len(record.Reasons))
	for _, reason := range record.Reasons {
		reasonCodes = append(reasonCodes, reason.Code)
	}
	assert.Contains(t, reasonCodes, "cache.generic")
}

func TestClassifier_ResourceDirectoryUsesTestContext(t *testing.T) {
	classifier := NewClassifier(DefaultPolicy())

	mainResources := classifier.Classify("/repo/src/main/resources")
	assert.Equal(t, []Type{TypeUnknown}, mainResources.Types)
	assert.True(t, mainResources.Included)

	testResources := classifier.Classify("/repo/src/test/resources")
	assert.Contains(t, testResources.Types, TypeTestFixture)
	assert.False(t, testResources.Included)

	genericData := classifier.Classify("/repo/data")
	assert.Equal(t, []Type{TypeUnknown}, genericData.Types)
	assert.True(t, genericData.Included)

	testData := classifier.Classify("/repo/src/test/data")
	assert.Contains(t, testData.Types, TypeTestFixture)
	assert.False(t, testData.Included)
}

func TestClassifier_ConcurrentPolicyAndRuleRewrite(t *testing.T) {
	classifier := NewClassifier(DefaultPolicy())
	table := NewTable()

	var wg sync.WaitGroup
	for worker := 0; worker < 4; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for iteration := 0; iteration < 1000; iteration++ {
				if iteration%2 == 0 {
					classifier.ReplacePolicy(DefaultPolicy())
				} else {
					classifier.ReplacePolicy(AuditPolicy())
				}
				record := classifier.Classify(fmt.Sprintf("/scan/worker-%d/cache-%d", worker, iteration))
				table.Add(record)
			}
		}(worker)
	}

	for worker := 0; worker < 2; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for iteration := 0; iteration < 500; iteration++ {
				classifier.ReplaceRules(DefaultRules()...)
				_ = classifier.Rules()
			}
		}()
	}

	wg.Wait()
	assert.Equal(t, 4000, table.Len())
}

func TestClassifier_100kDirectoriesPerformanceGate(t *testing.T) {
	classifier := NewClassifier(DefaultPolicy())
	categories := []string{"src", "cmd", "internal", "pkg", "dist", "node_modules", "testdata", "cache", "fixtures", "target"}
	paths := make([]string, 100_000)
	for index := range paths {
		paths[index] = fmt.Sprintf("/scan/%06d/%s", index, categories[index%len(categories)])
	}

	start := time.Now()
	excluded := 0
	for _, path := range paths {
		record := classifier.Classify(path)
		if !record.Included {
			excluded++
		}
	}
	elapsed := time.Since(start)

	t.Logf("classified 100000 directories in %s; excluded=%d", elapsed, excluded)
	assert.Greater(t, excluded, 0)
	require.Less(t, elapsed, 2*time.Second, "100k directory classification must stay below 2s")
}

func BenchmarkClassifier_100kDirectories(b *testing.B) {
	classifier := NewClassifier(DefaultPolicy())
	categories := []string{"src", "cmd", "internal", "pkg", "dist", "node_modules", "testdata", "cache", "fixtures", "target"}
	paths := make([]string, 100_000)
	for index := range paths {
		paths[index] = fmt.Sprintf("/scan/%06d/%s", index, categories[index%len(categories)])
	}

	b.ReportAllocs()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		for _, path := range paths {
			_ = classifier.Classify(path)
		}
	}
}
