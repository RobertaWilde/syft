package directoryclassification

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTable_RenderMarkdownContainsRequiredColumns(t *testing.T) {
	table := NewTable()
	table.Add(Record{
		Path:        "/repo/node_modules",
		Types:       []Type{TypeBuildCache},
		PrimaryType: TypeBuildCache,
		Reasons:     []Reason{{Code: "cache.package-managers", Type: TypeBuildCache, Match: "node_modules", Detail: "exact directory name"}},
		Included:    false,
		Decision:    DecisionExclude,
	})
	table.Add(Record{
		Path:        "/repo/dist",
		Types:       []Type{TypeReleaseArtifact},
		PrimaryType: TypeReleaseArtifact,
		Reasons:     []Reason{{Code: "release.distribution", Type: TypeReleaseArtifact, Match: "dist"}},
		Included:    true,
		Decision:    DecisionInclude,
	})

	markdown := RenderMarkdown(table)

	assert.Contains(t, markdown, "| 目录 | 类型判定 | 是否计入 | 过滤依据 |")
	assert.Contains(t, markdown, "/repo/node_modules")
	assert.Contains(t, markdown, "build-cache / 构建缓存")
	assert.Contains(t, markdown, "否 (exclude)")
	assert.Contains(t, markdown, "cache.package-managers")
	assert.Contains(t, markdown, "/repo/dist")
	assert.Contains(t, markdown, "release-artifact / 发布产物")
	assert.Contains(t, markdown, "是 (include)")
}

func TestTable_RenderCSVAndJSON(t *testing.T) {
	table := NewTable()
	table.Add(Record{
		Path:           "/repo/testdata",
		Types:          []Type{TypeTestFixture},
		PrimaryType:    TypeTestFixture,
		Reasons:        []Reason{{Code: "fixture.standard", Type: TypeTestFixture, Match: "testdata"}},
		Included:       false,
		Decision:       DecisionExclude,
		PolicyRevision: 1,
	})

	csvContents, err := RenderCSV(table)
	require.NoError(t, err)
	reader := csv.NewReader(strings.NewReader(csvContents))
	records, err := reader.ReadAll()
	require.NoError(t, err)
	require.Len(t, records, 2)
	assert.Equal(t, "path", records[0][0])
	assert.Equal(t, "/repo/testdata", records[1][0])
	assert.Equal(t, "test-fixture", records[1][6])
	assert.Equal(t, "false", records[1][7])

	jsonContents, err := RenderJSON(table)
	require.NoError(t, err)
	var decoded struct {
		Rows  []Record `json:"rows"`
		Stats Stats    `json:"stats"`
	}
	require.NoError(t, json.Unmarshal(jsonContents, &decoded))
	require.Len(t, decoded.Rows, 1)
	assert.Equal(t, "/repo/testdata", decoded.Rows[0].Path)
	assert.Equal(t, 1, decoded.Stats.Excluded)
	assert.Equal(t, 1, decoded.Stats.ByType[TypeTestFixture])
}

func TestTable_ConcurrentAddAndSnapshot(t *testing.T) {
	table := NewTable()
	var wg sync.WaitGroup
	for worker := 0; worker < 8; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for index := 0; index < 250; index++ {
				table.Add(Record{
					Path:        "/repo/cache",
					Types:       []Type{TypeBuildCache},
					PrimaryType: TypeBuildCache,
					Included:    false,
					Decision:    DecisionExclude,
				})
			}
		}(worker)
	}
	wg.Wait()
	assert.Equal(t, 2000, table.Len())
	assert.Equal(t, 2000, table.Stats().Excluded)
	assert.Len(t, table.Rows(), 2000)
}
