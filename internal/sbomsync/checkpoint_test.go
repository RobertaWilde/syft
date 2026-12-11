package sbomsync

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/sbom"
)

func checkpointTestSBOM() *sbom.SBOM {
	from := testPackage("from-pkg", "1.0")
	to := testPackage("to-pkg", "2.0")
	s := testSBOM(from, to)
	s.Relationships = []artifact.Relationship{
		{From: from, To: to, Type: artifact.DependencyOfRelationship},
	}
	return s
}

func TestCheckpointer_LoadMissingReturnsSentinel(t *testing.T) {
	cp := NewCheckpointer(filepath.Join(t.TempDir(), "nested", "checkpoint"))

	_, err := cp.Load()
	require.ErrorIs(t, err, ErrCheckpointNotFound)
}

func TestCheckpointer_SaveAndLoadRoundTripsState(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "checkpoint")
	checkpointer := NewCheckpointer(dir)

	original := checkpointTestSBOM()
	tasks := []string{"task-b", "task-a", "task-b"}

	require.NoError(t, checkpointer.Save(original, tasks))

	restored, err := checkpointer.Load()
	require.NoError(t, err)
	require.NotNil(t, restored.SBOM)

	// package set is fully recovered, including content-derived IDs
	require.Equal(t, original.Artifacts.Packages.PackageCount(), restored.SBOM.Artifacts.Packages.PackageCount())
	for _, originalPkg := range original.Artifacts.Packages.Sorted() {
		require.NotNil(t, restored.SBOM.Artifacts.Packages.Package(originalPkg.ID()))
	}

	// relationships survive the round trip
	require.Len(t, restored.SBOM.Relationships, 1)
	require.Equal(t, artifact.DependencyOfRelationship, restored.SBOM.Relationships[0].Type)

	// task names are de-duplicated and sorted on disk
	require.Equal(t, []string{"task-a", "task-b"}, restored.TaskNames())
	require.True(t, restored.IsTaskComplete("task-a"))
	require.False(t, restored.IsTaskComplete("task-c"))
}

func TestCheckpointer_SaveOverwritesAtomically(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	first := testSBOM(testPackage("first", "1"))
	require.NoError(t, checkpointer.Save(first, []string{"task-a"}))

	second := testSBOM(testPackage("first", "1"), testPackage("second", "1"))
	require.NoError(t, checkpointer.Save(second, []string{"task-a", "task-b"}))

	restored, err := checkpointer.Load()
	require.NoError(t, err)
	require.Equal(t, 2, restored.SBOM.Artifacts.Packages.PackageCount())
	require.True(t, restored.IsTaskComplete("task-b"))

	// no staging directory is left behind after a committed save
	_, err = os.Stat(checkpointer.stagingDir())
	require.True(t, os.IsNotExist(err))
}

func TestCheckpointer_InterruptedSaveLeavesPreviousCheckpointIntact(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	original := testSBOM(testPackage("good", "1"))
	require.NoError(t, checkpointer.Save(original, []string{"task-a"}))

	// simulate an interrupted second save: a stale staging directory is left in place
	require.NoError(t, os.MkdirAll(checkpointer.stagingDir(), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(checkpointer.stagingDir(), checkpointSBOMName), []byte("{partial"), 0o600))

	restored, err := checkpointer.Load()
	require.NoError(t, err)
	require.Equal(t, 1, restored.SBOM.Artifacts.Packages.PackageCount())
	require.True(t, restored.IsTaskComplete("task-a"))

	// stale staging state is cleaned up during load
	_, err = os.Stat(checkpointer.stagingDir())
	require.True(t, os.IsNotExist(err))
}

func TestCheckpointer_CorruptSnapshotIsRejected(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))
	require.NoError(t, checkpointer.Save(checkpointTestSBOM(), []string{"task-a"}))

	// tamper with the snapshot after the checksum was recorded
	sbomPath := filepath.Join(checkpointer.Dir(), checkpointSBOMName)
	require.NoError(t, os.WriteFile(sbomPath, []byte(`{"tampered":true}`), 0o600))

	_, err := checkpointer.Load()
	require.ErrorIs(t, err, ErrCheckpointCorrupt)
}

func TestCheckpointer_UnsupportedVersionIsRejected(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))
	require.NoError(t, checkpointer.Save(checkpointTestSBOM(), []string{"task-a"}))

	manifestPath := filepath.Join(checkpointer.Dir(), checkpointManifestName)
	manifest := checkpointManifest{
		Version:        999,
		SBOMChecksum:   "deadbeef",
		CompletedTasks: []string{"task-a"},
	}
	encoded, err := json.Marshal(manifest)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(manifestPath, encoded, 0o600))

	_, err = checkpointer.Load()
	require.ErrorIs(t, err, ErrCheckpointCorrupt)
}

func TestCheckpointer_DeleteRemovesState(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))
	require.NoError(t, checkpointer.Save(checkpointTestSBOM(), []string{"task-a"}))

	require.NoError(t, checkpointer.Delete())

	_, err := checkpointer.Load()
	require.ErrorIs(t, err, ErrCheckpointNotFound)

	// deleting again is not an error
	require.NoError(t, checkpointer.Delete())
}

func TestCheckpointer_ResumeSkipsCompletedWork(t *testing.T) {
	// the end-to-end resume contract: recovered state lets the runner skip finished tasks and
	// merge only new results, converging on the full set
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	firstPass := testSBOM(testPackage("p1", "1"))
	require.NoError(t, checkpointer.Save(firstPass, []string{"task-1"}))

	recovered, err := checkpointer.Load()
	require.NoError(t, err)

	working := recovered.SBOM
	allTasks := []string{"task-1", "task-2", "task-3"}
	var completed []string
	for _, taskName := range allTasks {
		if recovered.IsTaskComplete(taskName) {
			completed = append(completed, taskName)
			continue
		}

		// only genuinely new work runs and gets merged in
		newPkg := testPackage("pkg-"+taskName, "1")
		Merge(working, testSBOM(newPkg))
		completed = append(completed, taskName)
	}

	require.NoError(t, checkpointer.Save(working, completed))

	final, err := checkpointer.Load()
	require.NoError(t, err)
	require.Equal(t, 3, final.SBOM.Artifacts.Packages.PackageCount())
	require.ElementsMatch(t, []string{"task-1", "task-2", "task-3"}, final.TaskNames())
}

func TestCheckpointer_SaveRequiresSBOM(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))
	require.Error(t, checkpointer.Save(nil, nil))
}
