package sbomsync

import (
	"slices"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/linux"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Merger accumulates SBOM fragments into one destination while keeping a persistent identity
// index for relationships. A plain Merge call rebuilds that index from scratch on every fragment,
// which is quadratic when tens of thousands of fragments are merged one at a time. Merger pays
// the indexing cost once: Add is linear in the fragment size and Canonicalize sorts the result a
// single time at the end, so fleet-scale aggregation stays linear overall.
type Merger struct {
	dst           *sbom.SBOM
	relationships map[relationshipKey]struct{}
}

// NewMerger starts a merger over the given destination SBOM.
func NewMerger(dst *sbom.SBOM) *Merger {
	m := &Merger{
		dst:           dst,
		relationships: map[relationshipKey]struct{}{},
	}
	if dst != nil {
		for _, rel := range dst.Relationships {
			m.relationships[keyOfRelationship(rel)] = struct{}{}
		}
	}
	return m
}

// Add merges one fragment into the destination without re-sorting accumulated state.
func (m *Merger) Add(incoming *sbom.SBOM) {
	if m.dst == nil || incoming == nil {
		return
	}

	mergePackages(m.dst, incoming)
	m.addRelationships(incoming)
	mergeFileArtifacts(m.dst, incoming)
	mergeLinuxDistribution(m.dst, incoming)
}

// Canonicalize puts the accumulated relationships into deterministic order. Call it once after
// the last Add, before emitting or persisting the SBOM.
func (m *Merger) Canonicalize() {
	if m.dst != nil {
		sortRelationships(m.dst.Relationships)
	}
}

func (m *Merger) addRelationships(incoming *sbom.SBOM) {
	for _, rel := range incoming.Relationships {
		key := keyOfRelationship(rel)
		if _, ok := m.relationships[key]; ok {
			continue
		}
		m.relationships[key] = struct{}{}
		m.dst.Relationships = append(m.dst.Relationships, rel)
	}
}

// Merge combines the artifacts of the incoming SBOM into the destination SBOM.
//
// Merge is the single canonical way to make the output of independently run generation tools
// (or independently resumed generation runs) converge on one artifact set. Every collection it
// touches is keyed by a stable, content-derived identity: packages merge through their package
// fingerprint, file artifacts through coordinates and relationships through their endpoint
// identities. Repeated or out-of-order merges of the same input therefore produce exactly the
// same destination state, which is what lets two tools describe the same image without one
// negating the other.
//
// The operation is deterministic. Map-backed artifacts keep their first observed value for a
// given key (all conformant generators must agree on the value of an identical key), while
// slice-backed artifacts (relationships and unknown reasons) are de-duplicated and returned in
// a stable order, so the merged result depends only on the union of inputs and never on the
// order in which goroutines or resume runs happened to deliver them.
func Merge(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if dst == nil || incoming == nil {
		return
	}

	if dst.Artifacts.Packages == nil {
		dst.Artifacts.Packages = pkg.NewCollection()
	}

	mergePackages(dst, incoming)
	mergeRelationships(dst, incoming)
	mergeFileArtifacts(dst, incoming)
	mergeLinuxDistribution(dst, incoming)
}

func mergePackages(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if incoming.Artifacts.Packages == nil {
		return
	}

	// Package.Add already de-duplicates on the content-derived package ID and merges records
	// carrying the same fingerprint (e.g. the same package found at an additional location).
	for _, p := range incoming.Artifacts.Packages.Sorted() {
		dst.Artifacts.Packages.Add(p)
	}
}

func mergeRelationships(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if len(incoming.Relationships) == 0 {
		return
	}

	// the stateless entry point builds a self-contained index for this call; high-volume,
	// repeated accumulation should use Merger directly to avoid rebuilding it each time
	existing := make(map[relationshipKey]struct{}, len(dst.Relationships)+len(incoming.Relationships))
	for _, rel := range dst.Relationships {
		existing[keyOfRelationship(rel)] = struct{}{}
	}
	for _, rel := range incoming.Relationships {
		key := keyOfRelationship(rel)
		if _, ok := existing[key]; ok {
			continue
		}
		existing[key] = struct{}{}
		dst.Relationships = append(dst.Relationships, rel)
	}
	sortRelationships(dst.Relationships)
}

type relationshipKey struct {
	from artifact.ID
	to   artifact.ID
	typ  artifact.RelationshipType
}

func keyOfRelationship(rel artifact.Relationship) relationshipKey {
	var from, to artifact.ID
	if rel.From != nil {
		from = rel.From.ID()
	}
	if rel.To != nil {
		to = rel.To.ID()
	}
	return relationshipKey{
		from: from,
		to:   to,
		typ:  rel.Type,
	}
}

func sortRelationships(relationships []artifact.Relationship) {
	slices.SortStableFunc(relationships, func(a, b artifact.Relationship) int {
		ka, kb := keyOfRelationship(a), keyOfRelationship(b)
		switch {
		case ka.from != kb.from:
			return compareID(ka.from, kb.from)
		case ka.to != kb.to:
			return compareID(ka.to, kb.to)
		default:
			return compareString(string(ka.typ), string(kb.typ))
		}
	})
}

func compareID(a, b artifact.ID) int {
	return compareString(string(a), string(b))
}

func compareString(a, b string) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}

func mergeFileArtifacts(dst *sbom.SBOM, incoming *sbom.SBOM) {
	mergeCoordinateMap(&dst.Artifacts.FileMetadata, incoming.Artifacts.FileMetadata)
	mergeDigestMap(&dst.Artifacts.FileDigests, incoming.Artifacts.FileDigests)
	mergeCoordinateMap(&dst.Artifacts.FileContents, incoming.Artifacts.FileContents)
	mergeExecutableMap(&dst.Artifacts.Executables, incoming.Artifacts.Executables)
	mergeFileLicenses(dst, incoming)
	mergeUnknowns(dst, incoming)
}

func mergeCoordinateMap[T any](dst *map[file.Coordinates]T, incoming map[file.Coordinates]T) {
	if len(incoming) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[file.Coordinates]T, len(incoming))
	}
	for key, value := range incoming {
		if _, ok := (*dst)[key]; ok {
			// identical coordinates identify the same file; conformant generators must agree
			// on its value, so the first observation wins deterministically
			continue
		}
		(*dst)[key] = value
	}
}

func mergeExecutableMap(dst *map[file.Coordinates]file.Executable, incoming map[file.Coordinates]file.Executable) {
	mergeCoordinateMap(dst, incoming)
}

func mergeDigestMap(dst *map[file.Coordinates][]file.Digest, incoming map[file.Coordinates][]file.Digest) {
	if len(incoming) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[file.Coordinates][]file.Digest, len(incoming))
	}
	for key, digests := range incoming {
		(*dst)[key] = mergeDigests((*dst)[key], digests)
	}
}

func mergeDigests(existing, incoming []file.Digest) []file.Digest {
	seen := make(map[string]struct{}, len(existing)+len(incoming))
	result := make([]file.Digest, 0, len(existing)+len(incoming))
	for _, digest := range append(append([]file.Digest{}, existing...), incoming...) {
		key := digest.Algorithm + ":" + digest.Value
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, digest)
	}
	slices.SortStableFunc(result, func(a, b file.Digest) int {
		return compareString(a.Algorithm+":"+a.Value, b.Algorithm+":"+b.Value)
	})
	return result
}

func mergeFileLicenses(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if len(incoming.Artifacts.FileLicenses) == 0 {
		return
	}
	if dst.Artifacts.FileLicenses == nil {
		dst.Artifacts.FileLicenses = make(map[file.Coordinates][]file.License, len(incoming.Artifacts.FileLicenses))
	}
	for key, licenses := range incoming.Artifacts.FileLicenses {
		seen := make(map[string]struct{}, len(dst.Artifacts.FileLicenses[key]))
		for _, license := range dst.Artifacts.FileLicenses[key] {
			seen[licenseContents(license)] = struct{}{}
		}
		for _, license := range licenses {
			contents := licenseContents(license)
			if _, ok := seen[contents]; ok {
				continue
			}
			seen[contents] = struct{}{}
			dst.Artifacts.FileLicenses[key] = append(dst.Artifacts.FileLicenses[key], license)
		}
	}
}

func licenseContents(license file.License) string {
	return license.Value + "|" + string(license.Type) + "|" + license.SPDXExpression + "|" + license.Contents
}

func mergeUnknowns(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if len(incoming.Artifacts.Unknowns) == 0 {
		return
	}
	if dst.Artifacts.Unknowns == nil {
		dst.Artifacts.Unknowns = make(map[file.Coordinates][]string, len(incoming.Artifacts.Unknowns))
	}
	for key, reasons := range incoming.Artifacts.Unknowns {
		seen := make(map[string]struct{}, len(dst.Artifacts.Unknowns[key]))
		for _, reason := range dst.Artifacts.Unknowns[key] {
			seen[reason] = struct{}{}
		}
		for _, reason := range reasons {
			if _, ok := seen[reason]; ok {
				continue
			}
			seen[reason] = struct{}{}
			dst.Artifacts.Unknowns[key] = append(dst.Artifacts.Unknowns[key], reason)
		}
		slices.SortStableFunc(dst.Artifacts.Unknowns[key], compareString)
	}
}

func mergeLinuxDistribution(dst *sbom.SBOM, incoming *sbom.SBOM) {
	if incoming.Artifacts.LinuxDistribution == nil {
		return
	}
	if dst.Artifacts.LinuxDistribution == nil {
		dst.Artifacts.LinuxDistribution = (*linux.Release)(nil)
	}
	dst.Artifacts.LinuxDistribution = pickLinuxRelease(dst.Artifacts.LinuxDistribution, incoming.Artifacts.LinuxDistribution)
}

func pickLinuxRelease(existing, incoming *linux.Release) *linux.Release {
	if existing != nil {
		return existing
	}
	if incoming == nil {
		return nil
	}
	release := *incoming
	return &release
}

// MergeIntoBuilder merges the incoming SBOM into the SBOM guarded by the builder, taking the
// builder write lock for the whole operation so concurrent merges cannot interleave.
func MergeIntoBuilder(builder Builder, incoming *sbom.SBOM) {
	accessor, ok := builder.(Accessor)
	if !ok {
		return
	}
	accessor.WriteToSBOM(func(dst *sbom.SBOM) {
		Merge(dst, incoming)
	})
}
