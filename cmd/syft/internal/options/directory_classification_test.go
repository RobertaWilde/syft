package options

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/source/directoryclassification"
)

func TestDirectoryClassificationOptions_PostLoadAndConfig(t *testing.T) {
	opts := DefaultDirectoryClassification()
	opts.ExcludeTypes = []string{"build-cache,测试夹具", "release-artifact"}

	require.NoError(t, opts.PostLoad())
	assert.ElementsMatch(t, []string{"build-cache", "test-fixture", "release-artifact"}, opts.ExcludeTypes)

	cfg, err := opts.Config()
	require.NoError(t, err)
	require.NotNil(t, cfg)
	assert.True(t, cfg.Enabled)
	assert.True(t, cfg.IncludeUnknown)
	assert.ElementsMatch(t, []string{
		string(directoryclassification.TypeBuildCache),
		string(directoryclassification.TypeTestFixture),
		string(directoryclassification.TypeReleaseArtifact),
	}, cfg.ExcludeTypes)
}

func TestDirectoryClassificationOptions_InvalidType(t *testing.T) {
	opts := DefaultDirectoryClassification()
	opts.ExcludeTypes = []string{"not-a-directory-type"}

	err := opts.PostLoad()
	require.Error(t, err)
}

func TestDirectoryClassificationOptions_ConfigDisabledByDefault(t *testing.T) {
	opts := DefaultDirectoryClassification()
	cfg, err := opts.Config()
	require.NoError(t, err)
	assert.Nil(t, cfg)
}

func TestDirectoryClassificationOptions_ExcludeUnknownAlias(t *testing.T) {
	opts := DefaultDirectoryClassification()
	opts.ExcludeTypes = []string{"未知"}

	require.NoError(t, opts.PostLoad())
	cfg, err := opts.Config()
	require.NoError(t, err)
	require.NotNil(t, cfg)

	policy, err := cfg.Policy()
	require.NoError(t, err)
	record := directoryclassification.NewClassifier(policy).Classify("/repo/plain-directory")
	assert.False(t, record.Included)
	assert.Equal(t, directoryclassification.TypeUnknown, record.PrimaryType)
}
