package fileresolver

import (
	"errors"
	"fmt"

	"github.com/anchore/stereoscope/pkg/filetree"
	"github.com/anchore/syft/syft/file"
)

var ErrSkipPath = errors.New("skip path")

var _ file.Resolver = (*Directory)(nil)

// Directory implements path and content access for the directory data source.
type Directory struct {
	FiletreeResolver
	path    string
	indexer *directoryIndexer
}

func NewFromDirectory(root, base string, pathFilters ...PathIndexVisitor) (*Directory, error) {
	return NewFromDirectoryWithBoundary(root, base, true, pathFilters...)
}

// NewFromDirectoryWithBoundary is like NewFromDirectory but lets the caller decide whether symlink and
// mount-point boundary enforcement is active. enforceBoundary=false restores the legacy behavior of
// following symlinks that resolve outside of the scan root.
func NewFromDirectoryWithBoundary(root, base string, enforceBoundary bool, pathFilters ...PathIndexVisitor) (*Directory, error) {
	resolver, err := newFromDirectoryWithoutIndexWithBoundary(root, base, enforceBoundary, pathFilters...)
	if err != nil {
		return nil, err
	}

	return resolver, resolver.buildIndex()
}

func newFromDirectoryWithoutIndex(root, base string, pathFilters ...PathIndexVisitor) (*Directory, error) {
	return newFromDirectoryWithoutIndexWithBoundary(root, base, true, pathFilters...)
}

func newFromDirectoryWithoutIndexWithBoundary(root, base string, enforceBoundary bool, pathFilters ...PathIndexVisitor) (*Directory, error) {
	chroot, err := NewChrootContextFromCWD(root, base)
	if err != nil {
		return nil, fmt.Errorf("unable to interpret chroot context: %w", err)
	}

	cleanRoot := chroot.Root()
	cleanBase := chroot.Base()

	return &Directory{
		path: cleanRoot,
		FiletreeResolver: FiletreeResolver{
			Chroot: *chroot,
			Tree:   filetree.New(),
			Index:  filetree.NewIndex(),
			Opener: nativeOSFileOpener,
		},
		indexer: newDirectoryIndexerWithBoundary(cleanRoot, cleanBase, enforceBoundary, pathFilters...),
	}, nil
}

func (r *Directory) buildIndex() error {
	if r.indexer == nil {
		return fmt.Errorf("no directory indexer configured")
	}
	tree, index, err := r.indexer.build()
	if err != nil {
		return err
	}

	r.Tree = tree
	r.Index = index
	r.SearchContext = filetree.NewSearchContext(tree, index)

	return nil
}

// Stringer to represent a directory path data source
func (r *Directory) String() string {
	return fmt.Sprintf("dir:%s", r.path)
}

// SkippedLinks returns the symlinks and mount points the indexer deliberately did not traverse because they
// would cross the scan boundary. It returns nil when boundary enforcement is disabled.
func (r *Directory) SkippedLinks() []SkippedLink {
	if r.indexer == nil {
		return nil
	}
	return r.indexer.SkippedLinks()
}
