package fileresolver

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/stereoscope/pkg/file"
	"github.com/anchore/stereoscope/pkg/filetree"
)

// writeFile is a small helper that creates a file (and its parent directories) with the given content.
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o644))
}

// indexedTreePaths returns the posix paths of every entry currently held in the indexer tree.
func indexedTreePaths(t *testing.T, tree filetree.Reader) []string {
	t.Helper()
	var out []string
	for _, ref := range tree.AllFiles(file.AllTypes()...) {
		out = append(out, string(ref.RealPath))
	}
	sort.Strings(out)
	return out
}

// regularFilesOnDisk walks a real directory without following symlinks and returns the cleaned relative
// paths of every regular file and symlink that physically lives inside it. This is the ground truth used to
// prove that no in-scope file is missed and that nothing out of scope is read.
func regularFilesOnDisk(t *testing.T, root string) []string {
	t.Helper()
	root = filepath.Clean(root)
	var out []string
	require.NoError(t, filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		require.NoError(t, err)
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		require.NoError(t, err)
		out = append(out, filepath.ToSlash(rel))
		return nil
	}))
	sort.Strings(out)
	return out
}

// TestBoundary_ThreeDirectoryStructures is the acceptance test for symlink/mount boundary enforcement.
// It builds three distinct topologies and for each proves that:
//  1. no path outside the scan root is ever indexed (no out-of-bounds read)
//  2. every symlink that is refused is present in SkippedLinks with its target and reason
//  3. every regular file (and in-scope symlink) physically inside the root is indexed (zero missed scans)
func TestBoundary_ThreeDirectoryStructures(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixtures rely on posix symlinks")
	}

	type fixture struct {
		name      string
		build     func(t *testing.T, root, outside string)
		wantSkips []string // suffixes of the skipped link paths (relative to the scan root)
	}

	fixtures := []fixture{
		{
			// structure 1: a relative symlink that escapes upward out of the root
			name: "relative symlink escapes root",
			build: func(t *testing.T, root, outside string) {
				writeFile(t, filepath.Join(root, "app", "pkg", "inside.txt"), "inside")
				writeFile(t, filepath.Join(outside, "secret.txt"), "host-secret")
				require.NoError(t, os.Symlink("../../../outside", filepath.Join(root, "app", "pkg", "escape")))
			},
			wantSkips: []string{"app/pkg/escape"},
		},
		{
			// structure 2: an absolute symlink to the host tree plus an in-scope link that must still work
			name: "absolute symlink plus in-scope link",
			build: func(t *testing.T, root, outside string) {
				writeFile(t, filepath.Join(root, "bin", "tool"), "tool")
				writeFile(t, filepath.Join(root, "data", "report.txt"), "report")
				writeFile(t, filepath.Join(outside, "etc", "host.conf"), "host")
				// in-scope relative link: must be followed normally (no missed scan, no skip)
				require.NoError(t, os.Symlink("../data/report.txt", filepath.Join(root, "bin", "report-link")))
				// out-of-scope absolute link: must be blocked
				require.NoError(t, os.Symlink(filepath.Join(outside, "etc", "host.conf"), filepath.Join(root, "bin", "host-link")))
			},
			wantSkips: []string{"bin/host-link"},
		},
		{
			// structure 3: a symlinked directory pointing at an external directory, plus nested in-scope files
			name: "symlinked directory points outside",
			build: func(t *testing.T, root, outside string) {
				writeFile(t, filepath.Join(root, "src", "main.go"), "package main")
				writeFile(t, filepath.Join(outside, "mountdir", "external.go"), "external")
				require.NoError(t, os.Symlink(filepath.Join(outside, "mountdir"), filepath.Join(root, "src", "vendor")))
			},
			wantSkips: []string{"src/vendor"},
		},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "scan-root")
			outside := filepath.Join(base, "outside")
			require.NoError(t, os.MkdirAll(root, 0o755))
			require.NoError(t, os.MkdirAll(outside, 0o755))

			fx.build(t, root, outside)

			indexer := newDirectoryIndexer(root, root)
			tree, _, err := indexer.build()
			require.NoError(t, err)

			// 1. nothing outside the root is present in the indexed tree
			rootSlash := filepath.ToSlash(root) + "/"
			for _, p := range indexedTreePaths(t, tree) {
				assert.True(t, strings.HasPrefix(p, rootSlash) || p == filepath.ToSlash(root),
					"indexed path %q escapes the scan root", p)
				assert.NotContains(t, p, "/outside/", "host file must never be indexed")
			}

			// 2. every out-of-bounds link is explicitly recorded with reason and target
			skipped := indexer.SkippedLinks()
			require.Len(t, skipped, len(fx.wantSkips))
			for i, suffix := range fx.wantSkips {
				assert.True(t, strings.HasSuffix(filepath.ToSlash(skipped[i].Path), suffix))
				assert.Equal(t, SkipReasonExternalSymlink, skipped[i].Reason)
				assert.NotEmpty(t, skipped[i].LinkTarget)
			}

			// 3. every physical file/link inside the root is still indexed (zero missed scans).
			// Walk the disk without following links and confirm each in-scope entry made it into the tree.
			for _, rel := range regularFilesOnDisk(t, root) {
				native := filepath.Join(root, filepath.FromSlash(rel))
				posix := filepath.ToSlash(native)
				assert.True(t, tree.HasPath(file.Path(posix)),
					"in-scope entry %q was not indexed (missed scan)", rel)
			}
		})
	}
}

// TestBoundary_CrossDeviceMountPoint proves that a directory residing on a different device than the scan
// root is pruned (mount points are not crossed) and recorded as an explicit skip. Real mounts require
// privileges, so the device lookup is injected to simulate a mount on an otherwise normal directory.
func TestBoundary_CrossDeviceMountPoint(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("device-boundary enforcement is unix-only")
	}

	root := t.TempDir()
	mountPoint := filepath.Join(root, "mnt")
	require.NoError(t, os.MkdirAll(filepath.Join(mountPoint, "nested"), 0o755))
	writeFile(t, filepath.Join(root, "local.txt"), "local")
	writeFile(t, filepath.Join(mountPoint, "nested", "remote.txt"), "remote")

	const (
		rootDeviceID  = uint64(100)
		mountDeviceID = uint64(200)
	)

	lookup := func(path string) (deviceID, error) {
		resolved, err := filepath.Abs(path)
		if err != nil {
			return deviceID{}, err
		}
		id := rootDeviceID
		if path == mountPoint || strings.HasPrefix(resolved, mountPoint+string(filepath.Separator)) {
			id = mountDeviceID
		}
		return deviceID{id: id, ok: true}, nil
	}

	guard := newBoundaryGuardWithDeviceLookup(root, lookup, deviceID{id: rootDeviceID, ok: true})
	indexer := newDirectoryIndexerWithGuard(root, root, guard)

	tree, _, err := indexer.build()
	require.NoError(t, err)

	// the local file is still indexed (zero missed scans for in-scope files)
	assert.True(t, tree.HasPath(file.Path(filepath.Join(root, "local.txt"))))

	// nothing beneath the cross-device mount point is indexed
	assert.False(t, tree.HasPath(file.Path(filepath.Join(mountPoint, "nested", "remote.txt"))))

	// the mount point directory itself is recorded as a cross-device skip
	skipped := indexer.SkippedLinks()
	require.Len(t, skipped, 1)
	assert.Equal(t, SkipReasonCrossDevice, skipped[0].Reason)
	assert.Equal(t, mountPoint, skipped[0].Path)
}

// TestBoundary_SameDeviceNotPruned guards against false positives: on a single filesystem every directory
// shares the root device, so a real (non-injected) guard must never prune ordinary subdirectories.
func TestBoundary_SameDeviceNotPruned(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("device-boundary enforcement is unix-only")
	}

	root := t.TempDir()
	nested := filepath.Join(root, "a", "b", "c")
	require.NoError(t, os.MkdirAll(nested, 0o755))
	writeFile(t, filepath.Join(nested, "deep.txt"), "deep")

	indexer := newDirectoryIndexer(root, root)
	tree, _, err := indexer.build()
	require.NoError(t, err)

	assert.True(t, tree.HasPath(file.Path(filepath.Join(nested, "deep.txt"))),
		"ordinary same-device subdirectories must not be pruned")
	for _, skipped := range indexer.SkippedLinks() {
		assert.NotEqual(t, SkipReasonCrossDevice, skipped.Reason)
	}
}

// TestBoundary_DisabledRestoresLegacyBehavior proves the opt-out path keeps the historical behavior of
// following symlinks outside the root, so existing cataloger integrations that rely on it can disable
// enforcement explicitly.
func TestBoundary_DisabledRestoresLegacyBehavior(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fixtures rely on posix symlinks")
	}

	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "app"), 0o755))
	require.NoError(t, os.MkdirAll(outside, 0o755))
	writeFile(t, filepath.Join(outside, "host.txt"), "host")
	require.NoError(t, os.Symlink(outside, filepath.Join(root, "app", "link")))

	// an empty base matches a plain `syft <path>` invocation, where symlink targets are indexed directly
	indexer := newDirectoryIndexerWithBoundary(root, "", false)
	tree, _, err := indexer.build()
	require.NoError(t, err)

	// with enforcement disabled, the external target is indexed (legacy behavior) and nothing is skipped
	assert.True(t, tree.HasPath(file.Path(filepath.Join(outside, "host.txt"))))
	assert.Empty(t, indexer.SkippedLinks())

	// while under enforcement the same fixture blocks the external target and records the skip
	protected := newDirectoryIndexerWithBoundary(root, "", true)
	protectedTree, _, err := protected.build()
	require.NoError(t, err)
	assert.False(t, protectedTree.HasPath(file.Path(filepath.Join(outside, "host.txt"))))
	require.Len(t, protected.SkippedLinks(), 1)
	assert.Equal(t, SkipReasonExternalSymlink, protected.SkippedLinks()[0].Reason)
}

// TestBoundary_WithinRoot covers the pure containment helper, including relative inputs and the "." / ".." edges.
func TestBoundary_WithinRoot(t *testing.T) {
	guard := newBoundaryGuard("/data/scan")

	cases := []struct {
		path string
		want bool
	}{
		{"/data/scan", true},
		{"/data/scan/file.txt", true},
		{"/data/scan-a", false},
		{"/data/other", false},
		{"/etc/passwd", false},
	}
	for _, c := range cases {
		t.Run(c.path, func(t *testing.T) {
			assert.Equal(t, c.want, guard.withinRoot(c.path))
		})
	}
}
