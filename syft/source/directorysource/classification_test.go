package directorysource

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directoryclassification"
)

func TestDirectorySource_ClassificationAppliedDuringIndexing(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require privileges or developer mode on Windows")
	}
	work := t.TempDir()
	root := filepath.Join(work, "scan-root")
	outsideCache := filepath.Join(work, "outside-build-cache")

	require.NoError(t, os.MkdirAll(filepath.Join(root, "src"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dist"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "node_modules", "pkg"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "testdata", "fixture"), 0o755))
	require.NoError(t, os.MkdirAll(outsideCache, 0o755))

	keepFile := filepath.Join(root, "src", "dc-keep-source.txt")
	releaseFile := filepath.Join(root, "dist", "dc-release-artifact.txt")
	cacheFile := filepath.Join(root, "node_modules", "pkg", "dc-cache-package.json")
	fixtureFile := filepath.Join(root, "testdata", "fixture", "dc-test-fixture.txt")
	linkedCacheFile := filepath.Join(outsideCache, "dc-linked-cache.txt")

	require.NoError(t, os.WriteFile(keepFile, []byte("keep source"), 0o644))
	require.NoError(t, os.WriteFile(releaseFile, []byte("release output"), 0o644))
	require.NoError(t, os.WriteFile(cacheFile, []byte(`{"name":"dc-cache"}`), 0o644))
	require.NoError(t, os.WriteFile(fixtureFile, []byte("test fixture"), 0o644))
	require.NoError(t, os.WriteFile(linkedCacheFile, []byte("outside cache target"), 0o644))
	require.NoError(t, os.Symlink(outsideCache, filepath.Join(root, "dc-link-to-cache")))

	classificationConfig := &directoryclassification.Config{
		Enabled:        true,
		ExcludeTypes:   []string{string(directoryclassification.TypeBuildCache), string(directoryclassification.TypeTestFixture)},
		IncludeUnknown: true,
	}

	src, err := New(Config{
		Path: root,
		Base: root,
		Exclude: source.ExcludeConfig{
			DirectoryClassification: classificationConfig,
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, src.Close()) })

	directorySource, ok := src.(*directorySource)
	require.True(t, ok)
	table := directorySource.DirectoryClassificationTable()
	require.NotNil(t, table)

	resolver, err := src.FileResolver(source.SquashedScope)
	require.NoError(t, err)

	var indexedPaths []string
	for location := range resolver.AllLocations(context.Background()) {
		indexedPaths = append(indexedPaths, location.RealPath, location.AccessPath)
	}
	indexed := joinPaths(indexedPaths)

	assert.Contains(t, indexed, "dc-keep-source.txt")
	assert.Contains(t, indexed, "dc-release-artifact.txt")
	assert.NotContains(t, indexed, "dc-cache-package.json")
	assert.NotContains(t, indexed, "dc-test-fixture.txt")
	assert.NotContains(t, indexed, "dc-linked-cache.txt")
	assert.NotContains(t, indexed, outsideCache)

	rows := table.Rows()
	var linkRow *directoryclassification.Record
	var cacheRow *directoryclassification.Record
	var fixtureRow *directoryclassification.Record
	for i := range rows {
		row := &rows[i]
		switch filepath.Base(row.Path) {
		case "dc-link-to-cache":
			linkRow = row
		case "node_modules":
			cacheRow = row
		case "testdata":
			fixtureRow = row
		}
	}

	require.NotNil(t, cacheRow)
	assert.False(t, cacheRow.Included)
	assert.Contains(t, cacheRow.Types, directoryclassification.TypeBuildCache)

	require.NotNil(t, fixtureRow)
	assert.False(t, fixtureRow.Included)
	assert.Contains(t, fixtureRow.Types, directoryclassification.TypeTestFixture)

	require.NotNil(t, linkRow)
	assert.True(t, linkRow.Symlink)
	assert.False(t, linkRow.Included)
	assert.Contains(t, linkRow.Types, directoryclassification.TypeBuildCache)
	assert.Equal(t, outsideCache, linkRow.RealPath)

	markdown := directoryclassification.RenderMarkdown(table)
	assert.Contains(t, markdown, "| 目录 | 类型判定 | 是否计入 | 过滤依据 |")
	assert.Contains(t, markdown, "dc-link-to-cache")
	assert.Contains(t, markdown, "build-cache / 构建缓存")
}

func joinPaths(paths []string) string {
	result := ""
	for _, path := range paths {
		result += "\n" + path
	}
	return result
}
