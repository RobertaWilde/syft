package sbomsync

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

func testPackage(name, version string) pkg.Package {
	p := pkg.Package{
		Name:    name,
		Version: version,
		Type:    pkg.DebPkg,
		FoundBy: "test-cataloger",
	}
	p.SetID()
	return p
}

func testSBOM(packages ...pkg.Package) *sbom.SBOM {
	return &sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages: pkg.NewCollection(packages...),
		},
	}
}

func TestMerge_NilInputsAreSafe(t *testing.T) {
	Merge(nil, nil)

	dst := testSBOM(testPackage("a", "1"))
	Merge(dst, nil)
	require.Equal(t, 1, dst.Artifacts.Packages.PackageCount())

	Merge(nil, testSBOM(testPackage("b", "1")))
}

func TestMerge_UnionsPackagesFromBothTools(t *testing.T) {
	toolA := testSBOM(
		testPackage("shared", "1.0.0"),
		testPackage("only-in-a", "2.0.0"),
	)
	toolB := testSBOM(
		testPackage("shared", "1.0.0"),
		testPackage("only-in-b", "3.0.0"),
	)

	Merge(toolA, toolB)

	require.Equal(t, 3, toolA.Artifacts.Packages.PackageCount())
	require.NotNil(t, toolA.Artifacts.Packages.Package(testPackage("only-in-a", "2.0.0").ID()))
	require.NotNil(t, toolA.Artifacts.Packages.Package(testPackage("only-in-b", "3.0.0").ID()))
	require.NotNil(t, toolA.Artifacts.Packages.Package(testPackage("shared", "1.0.0").ID()))
}

func TestMerge_EquivalentSetsAreOrderIndependent(t *testing.T) {
	// two tools that each find the same two packages must converge on the same artifact set
	// regardless of which direction the merge runs
	p1 := testPackage("pkg-one", "1.0")
	p2 := testPackage("pkg-two", "2.0")

	leftFirst := testSBOM(p1)
	Merge(leftFirst, testSBOM(p2))

	rightFirst := testSBOM(p2)
	Merge(rightFirst, testSBOM(p1))

	require.Equal(t, leftFirst.Artifacts.Packages.PackageCount(), rightFirst.Artifacts.Packages.PackageCount())

	var leftIDs, rightIDs []artifact.ID
	for p := range leftFirst.Artifacts.Packages.Enumerate() {
		leftIDs = append(leftIDs, p.ID())
	}
	for p := range rightFirst.Artifacts.Packages.Enumerate() {
		rightIDs = append(rightIDs, p.ID())
	}
	require.ElementsMatch(t, leftIDs, rightIDs)
}

func TestMerge_IsIdempotent(t *testing.T) {
	dst := testSBOM(testPackage("a", "1"))
	incoming := testSBOM(testPackage("a", "1"), testPackage("b", "1"))

	Merge(dst, incoming)
	require.Equal(t, 2, dst.Artifacts.Packages.PackageCount())

	// merging the same input again changes nothing
	Merge(dst, incoming)
	require.Equal(t, 2, dst.Artifacts.Packages.PackageCount())
}

func TestMerge_RelationshipsAreDedupedAndSorted(t *testing.T) {
	from := testPackage("from", "1")
	to := testPackage("to", "1")

	rel := artifact.Relationship{From: from, To: to, Type: artifact.DependencyOfRelationship}

	dst := testSBOM(from, to)
	dst.Relationships = []artifact.Relationship{rel}

	incoming := testSBOM(from, to)
	// same relationship delivered again, plus a second one in "reverse discovery order"
	incoming.Relationships = []artifact.Relationship{
		rel,
		{From: to, To: from, Type: artifact.ContainsRelationship},
	}

	Merge(dst, incoming)

	require.Len(t, dst.Relationships, 2)

	// running the same merge again must not add duplicates
	Merge(dst, incoming)
	require.Len(t, dst.Relationships, 2)

	// result is deterministically sorted by endpoint identities
	for i := 1; i < len(dst.Relationships); i++ {
		prev := keyOfRelationship(dst.Relationships[i-1])
		curr := keyOfRelationship(dst.Relationships[i])
		require.True(t, prev.from <= curr.from || (prev.from == curr.from && prev.to <= curr.to))
	}
}

func TestMerge_FileArtifactsAreUnionedByCoordinates(t *testing.T) {
	coord1 := file.NewCoordinates("/etc/hosts", "")
	coord2 := file.NewCoordinates("/etc/os-release", "")

	dst := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	dst.Artifacts.FileMetadata = map[file.Coordinates]file.Metadata{coord1: {}}
	dst.Artifacts.FileContents = map[file.Coordinates]string{coord1: "first"}

	incoming := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	incoming.Artifacts.FileMetadata = map[file.Coordinates]file.Metadata{
		coord1: {}, // duplicate coordinates from the other tool
		coord2: {},
	}
	incoming.Artifacts.FileContents = map[file.Coordinates]string{coord2: "second"}

	Merge(dst, incoming)

	require.Len(t, dst.Artifacts.FileMetadata, 2)
	require.Len(t, dst.Artifacts.FileContents, 2)

	// first writer wins deterministically on a colliding key
	require.Equal(t, "first", dst.Artifacts.FileContents[coord1])
}

func TestMerge_DigestsAreDedupedAndSorted(t *testing.T) {
	coord := file.NewCoordinates("/bin/sh", "")

	dst := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	dst.Artifacts.FileDigests = map[file.Coordinates][]file.Digest{
		coord: {{Algorithm: "sha256", Value: "aaa"}},
	}

	incoming := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	incoming.Artifacts.FileDigests = map[file.Coordinates][]file.Digest{
		coord: {
			{Algorithm: "sha256", Value: "aaa"}, // duplicate
			{Algorithm: "md5", Value: "bbb"},
		},
	}

	Merge(dst, incoming)

	digests := dst.Artifacts.FileDigests[coord]
	require.Len(t, digests, 2)
	require.Equal(t, "md5:bbb", digests[0].Algorithm+":"+digests[0].Value)
	require.Equal(t, "sha256:aaa", digests[1].Algorithm+":"+digests[1].Value)
}

func TestMerge_UnknownsAreDedupedAndSorted(t *testing.T) {
	coord := file.NewCoordinates("/var/log", "")

	dst := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	dst.Artifacts.Unknowns = map[file.Coordinates][]string{coord: {"b-reason"}}

	incoming := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	incoming.Artifacts.Unknowns = map[file.Coordinates][]string{
		coord: {"b-reason", "a-reason", "c-reason"},
	}

	Merge(dst, incoming)

	require.Equal(t, []string{"a-reason", "b-reason", "c-reason"}, dst.Artifacts.Unknowns[coord])
}

func TestMerge_LinuxDistributionFirstWins(t *testing.T) {
	dst := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	dst.Artifacts.LinuxDistribution = &linux.Release{ID: "debian", VersionID: "12"}

	incoming := &sbom.SBOM{Artifacts: sbom.Artifacts{
		Packages:          pkg.NewCollection(),
		LinuxDistribution: &linux.Release{ID: "ubuntu", VersionID: "24.04"},
	}}

	Merge(dst, incoming)

	require.Equal(t, "debian", dst.Artifacts.LinuxDistribution.ID)

	// but a missing distribution is filled in
	empty := &sbom.SBOM{Artifacts: sbom.Artifacts{Packages: pkg.NewCollection()}}
	Merge(empty, incoming)
	require.Equal(t, "ubuntu", empty.Artifacts.LinuxDistribution.ID)
}

func TestMergeIntoBuilder_TakesWriteLock(t *testing.T) {
	builder := NewBuilder(testSBOM())
	incoming := testSBOM(testPackage("new", "1.0"))

	MergeIntoBuilder(builder, incoming)

	accessor := builder.(Accessor)
	accessor.ReadFromSBOM(func(s *sbom.SBOM) {
		require.Equal(t, 1, s.Artifacts.Packages.PackageCount())
	})
}

func TestMerge_RepeatedMergesConverge(t *testing.T) {
	// simulates many incremental resume/concurrency merges and asserts the final state is the
	// union with no duplicates and a stable relationship order
	base := testSBOM()

	pkgs := []pkg.Package{
		testPackage("p1", "1"),
		testPackage("p2", "1"),
		testPackage("p3", "1"),
	}

	for round := 0; round < 5; round++ {
		for _, p := range pkgs {
			chunk := testSBOM(p)
			chunk.Relationships = []artifact.Relationship{
				{From: p, To: p, Type: artifact.ContainsRelationship},
			}
			Merge(base, chunk)
		}
	}

	require.Equal(t, 3, base.Artifacts.Packages.PackageCount())
	require.Len(t, base.Relationships, 3)
}
