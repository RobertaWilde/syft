package fileresolver

import (
	"os"
	"path/filepath"
)

// SkipReason describes why the indexer refused to traverse a path.
type SkipReason string

const (
	// SkipReasonExternalSymlink indicates a symlink whose resolved target is outside of the scan root.
	SkipReasonExternalSymlink SkipReason = "symlink-target-outside-root"

	// SkipReasonCrossDevice indicates a directory entry that resides on a different device than the scan root
	// (that is, a mount point or bind mount that would make the walk cross a filesystem boundary).
	SkipReasonCrossDevice SkipReason = "cross-device-mount-point"
)

// SkippedLink records a path the indexer deliberately did not traverse so that the boundary decisions are
// observable to callers instead of being silently dropped.
type SkippedLink struct {
	// Path is the absolute, native path that was skipped (the symlink or the mount point itself).
	Path string

	// LinkTarget is the resolved absolute target of the symlink. It is empty for cross-device directory skips.
	LinkTarget string

	// Reason explains which boundary rule was violated.
	Reason SkipReason
}

// deviceID identifies the filesystem device backing a path. A zero value with ok=false means the device could
// not be determined, in which case device-boundary checks are disabled rather than failing the scan.
type deviceID struct {
	id uint64
	ok bool
}

// boundaryGuard keeps a directory walk inside a single filesystem subtree:
//   - symlinks may only be followed when their resolved target stays within the scan root
//   - directories may only be descended into when they reside on the same device as the scan root
//
// The guard never removes entries from the file tree. A symlink that points outside the root is still indexed
// as a symlink (so catalogers keep observing it); only the traversal of its target is suppressed.
type boundaryGuard struct {
	root         string
	rootDevice   deviceID
	deviceLookup func(string) (deviceID, error)
}

func newBoundaryGuard(root string) *boundaryGuard {
	cleanRoot := root
	if abs, err := filepath.Abs(cleanRoot); err == nil {
		cleanRoot = abs
	}
	// prefer the symlink-free path so the boundary matches the real tree the indexer walks, but keep the
	// absolute path when evaluation fails (e.g. a not-yet-existing root) rather than dropping the guard
	if resolved, err := filepath.EvalSymlinks(cleanRoot); err == nil {
		cleanRoot = resolved
	}

	guard := &boundaryGuard{
		root:         filepath.Clean(cleanRoot),
		deviceLookup: deviceIDFromPath,
	}

	if dev, err := guard.deviceLookup(cleanRoot); err == nil {
		guard.rootDevice = dev
	}

	return guard
}

// newBoundaryGuardWithDeviceLookup builds a guard whose device lookup is overridden. It exists so tests can
// simulate mount points without requiring real privileges; production code always uses newBoundaryGuard.
func newBoundaryGuardWithDeviceLookup(root string, lookup func(string) (deviceID, error), rootDevice deviceID) *boundaryGuard {
	guard := newBoundaryGuard(root)
	guard.deviceLookup = lookup
	guard.rootDevice = rootDevice
	return guard
}

// withinRoot reports whether the given path is the scan root itself or a descendant of it. Relative paths are
// resolved against the process working directory so the comparison always uses the guard's absolute root.
func (g boundaryGuard) withinRoot(path string) bool {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
	}

	if path == g.root {
		return true
	}
	rel, err := filepath.Rel(g.root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !filepath.IsAbs(rel) && !startsWithParent(rel)
}

// isRoot reports whether the given path resolves to the scan root itself.
func (g boundaryGuard) isRoot(path string) bool {
	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
	}
	return path == g.root
}

func startsWithParent(rel string) bool {
	return rel == ".." || len(rel) >= 3 && rel[:3] == ".."+string(filepath.Separator)
}

// crossesDevice reports whether the given directory sits on a different device than the scan root. When the
// device of either path cannot be determined, the check is intentionally permissive and reports false so
// that scanning is not broken on filesystems that do not expose device identifiers.
func (g boundaryGuard) crossesDevice(path string) bool {
	if !g.rootDevice.ok {
		return false
	}

	path = filepath.Clean(path)
	if !filepath.IsAbs(path) {
		if abs, err := filepath.Abs(path); err == nil {
			path = abs
		}
	}

	dev, err := g.deviceLookup(path)
	if err != nil || !dev.ok {
		return false
	}

	return dev.id != g.rootDevice.id
}

// resolveSymlinkTarget returns the cleaned absolute path a symlink points at without requiring the target to
// exist. Relative targets are resolved against the directory containing the link.
func resolveSymlinkTarget(linkPath string) (string, error) {
	target, err := os.Readlink(linkPath)
	if err != nil {
		return "", err
	}

	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(linkPath), target)
	}

	return filepath.Clean(target), nil
}
