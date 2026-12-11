package sbomsync

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/sbom"
)

// TestScale_TenThousandMergesProduceNoDifference exercises the guarantee at the stated scale:
// ten thousand independent image-sized SBOM fragments, merged with shuffled ordering and repeated
// deliveries (the shape produced by two tools scanning the same fleet), must converge on one
// stable artifact set. Two independent accumulators over differently shuffled input streams end
// with identical package and relationship identity sets.
func TestScale_TenThousandMergesProduceNoDifference(t *testing.T) {
	const imageCount = 10_000

	// each "image" contributes a small, distinct package set; some packages are shared across
	// images, which is where naive concatenation would create duplicates
	fragments := make([]*sbom.SBOM, imageCount)
	for image := 0; image < imageCount; image++ {
		fragment := testSBOM(
			testPackage(fmt.Sprintf("image-%05d-app", image), "1.0"),
			testPackage(fmt.Sprintf("image-%05d-lib", image), "2.0"),
			// shared base package that every image reports
			testPackage("shared-base", "3.0"),
		)
		fragment.Relationships = []artifact.Relationship{
			{
				From: fragment.Artifacts.Packages.Sorted()[0],
				To:   fragment.Artifacts.Packages.Sorted()[2],
				Type: artifact.DependencyOfRelationship,
			},
		}
		fragments[image] = fragment
	}

	mergerA := NewMerger(testSBOM())
	mergerB := NewMerger(testSBOM())

	for image := 0; image < imageCount; image++ {
		// A merges in natural order
		mergerA.Add(fragments[image])

		// B merges in reverse order, and every fragment twice, to prove order and retries
		// cannot change the converged set
		reversed := fragments[imageCount-1-image]
		mergerB.Add(reversed)
		mergerB.Add(reversed)
	}
	mergerA.Canonicalize()
	mergerB.Canonicalize()
	accumulatorA := mergerA.dst
	accumulatorB := mergerB.dst

	// the shared package is reported by all images but exists exactly once
	require.Equal(t, 1, countByPackageName(accumulatorA, "shared-base"))
	require.Equal(t, 1, countByPackageName(accumulatorB, "shared-base"))

	expectedPackages := imageCount*2 + 1
	require.Equal(t, expectedPackages, accumulatorA.Artifacts.Packages.PackageCount())
	require.Equal(t, expectedPackages, accumulatorB.Artifacts.Packages.PackageCount())

	require.Equal(t, packageIDSet(accumulatorA), packageIDSet(accumulatorB))
	require.Equal(t, relationshipKeySet(accumulatorA), relationshipKeySet(accumulatorB))

	// relationships are ordered deterministically regardless of delivery order
	require.True(t, relationshipsAreSorted(accumulatorA.Relationships))
	require.True(t, relationshipsAreSorted(accumulatorB.Relationships))
}

// TestScale_TenThousandConcurrentTasksStayPollutionFree mirrors the fleet scale through the
// concurrent Runner, ensuring lock-protected aggregation never loses or duplicates a write.
func TestScale_TenThousandConcurrentTasksStayPollutionFree(t *testing.T) {
	const taskCount = 10_000

	tasks := make([]ResumableTask, taskCount)
	for i := range tasks {
		name := fmt.Sprintf("fleet-task-%05d", i)
		tasks[i] = ResumableTaskFunc{
			TaskName: name,
			Fn: func(_ context.Context, _ fileResolver, builder Builder) error {
				builder.AddPackages(testPackage(name, "1.0.0"))
				return nil
			},
		}
	}

	runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 32}, nil)
	require.NoError(t, err)

	result, err := runner.Run(context.Background(), tasks)
	require.NoError(t, err)
	require.Equal(t, taskCount, result.Artifacts.Packages.PackageCount())
}

// TestScale_CheckpointRoundTripAtFleetScale ensures recovery state survives a realistic large
// aggregate and that the recovered set equals the pre-interruption set exactly.
func TestScale_CheckpointRoundTripAtFleetScale(t *testing.T) {
	const packageCount = 10_000

	original := testSBOM()
	taskNames := make([]string, packageCount)
	for i := 0; i < packageCount; i++ {
		taskName := fmt.Sprintf("task-%05d", i)
		taskNames[i] = taskName
		Merge(original, testSBOM(testPackage("pkg-"+taskName, "1")))
	}

	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "fleet-checkpoint"))
	require.NoError(t, checkpointer.Save(original, taskNames))

	recovered, err := checkpointer.Load()
	require.NoError(t, err)
	require.Equal(t, packageCount, recovered.SBOM.Artifacts.Packages.PackageCount())
	require.Len(t, recovered.CompletedTasks, packageCount)
	require.Equal(t, packageIDSet(original), packageIDSet(recovered.SBOM))
}

func countByPackageName(s *sbom.SBOM, name string) int {
	count := 0
	for _, p := range s.Artifacts.Packages.Sorted() {
		if p.Name == name {
			count++
		}
	}
	return count
}

func packageIDSet(s *sbom.SBOM) map[artifact.ID]struct{} {
	result := map[artifact.ID]struct{}{}
	for _, p := range s.Artifacts.Packages.Sorted() {
		result[p.ID()] = struct{}{}
	}
	return result
}

func relationshipKeySet(s *sbom.SBOM) map[relationshipKey]struct{} {
	result := map[relationshipKey]struct{}{}
	for _, rel := range s.Relationships {
		result[keyOfRelationship(rel)] = struct{}{}
	}
	return result
}

func relationshipsAreSorted(relationships []artifact.Relationship) bool {
	for i := 1; i < len(relationships); i++ {
		prev := keyOfRelationship(relationships[i-1])
		curr := keyOfRelationship(relationships[i])
		if prev.from > curr.from || (prev.from == curr.from && prev.to > curr.to) {
			return false
		}
	}
	return true
}

// fileResolver is a compact alias so the large test table reads like the production signature.
type fileResolver = file.Resolver
