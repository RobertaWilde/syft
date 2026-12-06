package directoryclassification

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRuntime_WalkAppliesPolicyAndRecordsOnlyDirectories(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation may require privileges or developer mode on Windows")
	}
	work := t.TempDir()
	root := filepath.Join(work, "scan-root")
	cacheTarget := filepath.Join(work, "outside-cache")

	require.NoError(t, os.MkdirAll(filepath.Join(root, "src"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dist"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "node_modules", "pkg"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "testdata", "fixture"), 0o755))
	require.NoError(t, os.MkdirAll(cacheTarget, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(root, "src", "keep.txt"), []byte("keep"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "dist", "release.txt"), []byte("release"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "node_modules", "pkg", "cache.json"), []byte("cache"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(root, "testdata", "fixture", "fixture.txt"), []byte("fixture"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(cacheTarget, "linked.txt"), []byte("linked cache"), 0o644))
	require.NoError(t, os.Symlink(cacheTarget, filepath.Join(root, "link-cache")))

	runtime, err := NewRuntime(DefaultConfig())
	require.NoError(t, err)
	require.NoError(t, runtime.Walk(root))

	rows := runtime.Table.Rows()
	paths := make(map[string]struct{}, len(rows))
	var linkRow *Record
	for i := range rows {
		paths[rows[i].Path] = struct{}{}
		if rows[i].Symlink {
			linkRow = &rows[i]
		}
	}

	assert.Contains(t, paths, filepath.Join(root, "src"))
	assert.Contains(t, paths, filepath.Join(root, "dist"))
	assert.Contains(t, paths, filepath.Join(root, "node_modules"))
	assert.Contains(t, paths, filepath.Join(root, "testdata"))
	assert.Contains(t, paths, filepath.Join(root, "link-cache"))

	assert.NotContains(t, paths, filepath.Join(root, "node_modules", "pkg"))
	assert.NotContains(t, paths, filepath.Join(root, "testdata", "fixture"))
	assert.NotContains(t, paths, filepath.Join(root, "src", "keep.txt"))

	require.NotNil(t, linkRow)
	assert.False(t, linkRow.Included)
	assert.Contains(t, linkRow.Types, TypeBuildCache)
	assert.Equal(t, cacheTarget, linkRow.RealPath)

	stats := runtime.Table.Stats()
	assert.Equal(t, stats.Total, len(rows))
	assert.Greater(t, stats.Excluded, 0)
}
