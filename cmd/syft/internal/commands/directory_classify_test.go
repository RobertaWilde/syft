package commands

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunDirectoryClassifyMarkdown(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "build-cache"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "testdata"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(root, "dist"), 0o755))

	opts := defaultDirectoryClassifyOptions()
	opts.Format = "markdown"
	opts.Classification.ExcludeTypes = []string{"build-cache", "test-fixture"}

	var output bytes.Buffer
	cmd := &cobra.Command{}
	cmd.SetOut(&output)

	require.NoError(t, runDirectoryClassify(cmd, opts, root))
	report := output.String()

	assert.Contains(t, report, "| 目录 | 类型判定 | 是否计入 | 过滤依据 |")
	assert.Contains(t, report, filepath.Join(root, "build-cache"))
	assert.Contains(t, report, "build-cache / 构建缓存")
	assert.Contains(t, report, "否 (exclude)")
	assert.Contains(t, report, filepath.Join(root, "testdata"))
	assert.Contains(t, report, "test-fixture / 测试夹具")
	assert.Contains(t, report, filepath.Join(root, "dist"))
	assert.Contains(t, report, "release-artifact / 发布产物")
	assert.Contains(t, report, "是 (include)")
}

func TestRunDirectoryClassifyCSVFile(t *testing.T) {
	root := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(root, "node_modules"), 0o755))

	outputPath := filepath.Join(t.TempDir(), "classification.csv")
	opts := defaultDirectoryClassifyOptions()
	opts.Format = "csv"
	opts.Output = outputPath
	opts.Classification.ExcludeTypes = []string{"build-cache"}

	cmd := &cobra.Command{}
	require.NoError(t, runDirectoryClassify(cmd, opts, root))

	contents, err := os.ReadFile(outputPath)
	require.NoError(t, err)
	report := string(contents)
	assert.Contains(t, report, "path,relative_path,real_path,link_target,symlink")
	assert.Contains(t, report, filepath.Join(root, "node_modules"))
	assert.Contains(t, report, "build-cache")
	assert.Contains(t, report, "false")
}
