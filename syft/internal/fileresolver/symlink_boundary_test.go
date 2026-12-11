package fileresolver

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// buildSymlinkBoundaryFixture creates:
//
//	root/
//	  inside.txt                      real file inside the scan root
//	  dir/
//	    good-link.txt -> ../inside.txt          legitimate in-root symlink
//	    escape.txt     -> ../../outside/secret  symlink resolving outside the root
//	  detour.txt     -> ../../outside/back-into-root  chain that leaves then re-enters the root
//	  loop          -> loop                      self-referencing symlink
//	outside/
//	  secret                         host file that must never be scanned
//	  back-into-root -> ../root/inside.txt
func buildSymlinkBoundaryFixture(t *testing.T) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fixture relies on posix symlinks")
	}

	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)

	scanRoot := filepath.Join(root, "root")
	outside := filepath.Join(root, "outside")
	require.NoError(t, os.MkdirAll(filepath.Join(scanRoot, "dir"), 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))

	require.NoError(t, os.WriteFile(filepath.Join(scanRoot, "inside.txt"), []byte("inside"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(outside, "secret"), []byte("host secret"), 0o644))

	require.NoError(t, os.Symlink("../inside.txt", filepath.Join(scanRoot, "dir", "good-link.txt")))
	require.NoError(t, os.Symlink("../../outside/secret", filepath.Join(scanRoot, "dir", "escape.txt")))
	require.NoError(t, os.Symlink("../inside.txt", filepath.Join(outside, "back-into-root")))
	require.NoError(t, os.Symlink("../../outside/back-into-root", filepath.Join(scanRoot, "detour.txt")))
	require.NoError(t, os.Symlink("loop", filepath.Join(scanRoot, "loop")))

	return scanRoot
}

func TestDirectoryResolver_SymlinkBoundary_LegitimateLinksStillResolve(t *testing.T) {
	root := buildSymlinkBoundaryFixture(t)

	resolver, err := NewFromDirectory(root, "")
	require.NoError(t, err)

	// the real in-root file is still indexed
	refs, err := resolver.FilesByPath("inside.txt")
	require.NoError(t, err)
	require.Len(t, refs, 1)

	// a symlink that stays within the root continues to resolve normally
	refs, err = resolver.FilesByPath("dir/good-link.txt")
	require.NoError(t, err)
	require.Len(t, refs, 1, "in-root symlink should still be followable")

	// the legitimate in-root link must never be flagged, even though other (tampered) links are
	for _, v := range resolver.SymlinkBoundaryViolations() {
		assert.NotEqual(t, "good-link.txt", filepath.Base(v.LinkPath))
	}
}

func TestDirectoryResolver_SymlinkBoundary_DoesNotEscapeRoot(t *testing.T) {
	root := buildSymlinkBoundaryFixture(t)

	resolver, err := NewFromDirectory(root, "")
	require.NoError(t, err)

	// the host file reached through the tampered link must not be reachable via the resolver
	refs, err := resolver.FilesByPath("dir/escape.txt")
	require.NoError(t, err)
	assert.Empty(t, refs, "out-of-root symlink must not be followable")

	// nothing under the outside directory should be present in the indexed tree
	for _, ref := range resolver.Tree.AllFiles() {
		assert.NotContains(t, string(ref.RealPath), "outside", "host file leaked into scan index")
	}

	violations := resolver.SymlinkBoundaryViolations()
	require.Len(t, violations, 3, "escape, detour and loop should each be recorded")

	links := map[string]bool{}
	for _, v := range violations {
		links[filepath.Base(v.LinkPath)] = true
		assert.Equal(t, root, v.Root)
		if filepath.Base(v.LinkPath) != "loop" {
			assert.False(t, isPathWithinRoot(v.Root, v.ResolvedTarget),
				"resolved target %q should be outside root %q", v.ResolvedTarget, v.Root)
		}
	}
	assert.True(t, links["escape.txt"])
	assert.True(t, links["detour.txt"], "a chain leaving and re-entering the root must still be detected")
	assert.True(t, links["loop"], "a symlink loop must be treated as a boundary violation")
}

func TestDirectoryResolver_SymlinkBoundary_RootReachedViaSymlink(t *testing.T) {
	root := buildSymlinkBoundaryFixture(t)

	// reaching the scan root itself through a symlink must not be mistaken for an escape
	parent := filepath.Dir(root)
	rootAlias := filepath.Join(parent, "root-alias")
	require.NoError(t, os.Symlink(filepath.Base(root), rootAlias))

	resolver, err := NewFromDirectory(rootAlias, "")
	require.NoError(t, err)

	refs, err := resolver.FilesByPath("inside.txt")
	require.NoError(t, err)
	require.Len(t, refs, 1)

	for _, v := range resolver.SymlinkBoundaryViolations() {
		assert.NotContains(t, v.LinkPath, "root-alias", "the root alias itself is not a boundary violation")
	}
}
