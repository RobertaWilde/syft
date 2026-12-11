package fileresolver

import (
	"os"
	"path/filepath"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/internal/windows"
)

// SymlinkBoundaryViolation records an attempt by a symlink to point outside of the scan root.
// The offending link is excluded from the resolvable file tree so it can never be followed,
// while its details are retained here for auditing.
type SymlinkBoundaryViolation struct {
	// LinkPath is the absolute path of the symlink that attempted to escape the scan root.
	LinkPath string

	// LinkTarget is the (possibly relative) target the symlink points to, as stored on disk.
	LinkTarget string

	// ResolvedTarget is the absolute, symlink-resolved target path. It may be empty when the
	// target does not exist or cannot be resolved.
	ResolvedTarget string

	// Root is the absolute, symlink-resolved scan root the link attempted to leave.
	Root string
}

// isPathWithinRoot reports whether the given absolute path is the root or a descendant of it.
// Both inputs are converted to posix paths so the check behaves identically on Windows.
func isPathWithinRoot(root, target string) bool {
	if windows.HostRunningOnWindows() {
		root = windows.ToPosix(root)
		target = windows.ToPosix(target)
	}
	return containsPath(filepath.Clean(target), filepath.Clean(root))
}

// guardSymlinkBoundary ensures a symlink cannot lead the walk outside of the scan root.
// It returns true when the link target stays within the root (and may be followed), and false
// when the link has been tampered with to escape the root. Every escape is logged at warn level
// and recorded on the indexer so that callers can inspect the attempted boundary crossing.
//
// Resolution is performed one hop at a time rather than with filepath.EvalSymlinks, because a
// tampered chain can leave the root and return to it (e.g. root/link -> ../outside/link -> root/file).
// EvalSymlinks only reports the final in-root destination and would miss the intermediate escape.
func (r *directoryIndexer) guardSymlinkBoundary(linkPath, linkTarget, targetAbsPath string) bool {
	current := filepath.Clean(targetAbsPath)

	const maxHops = 255
	for range maxHops {
		// every component reached while resolving the link chain must remain inside the root
		if !isPathWithinRoot(r.path, current) {
			r.recordBoundaryViolation(linkPath, linkTarget, current)
			return false
		}

		next, err := os.Readlink(current)
		if err != nil {
			// not a symlink (or unreadable): resolution ends here. A non-existent final target is a
			// broken link that cannot be followed anyway, which is handled by the caller's stat check.
			return true
		}

		// follow pure OS semantics: relative links resolve against the directory that holds them
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(current), next)
		}
		current = filepath.Clean(next)
	}

	// a chain that never terminates is a symlink loop; treat it as an escape attempt rather than
	// risk unbounded traversal
	r.recordBoundaryViolation(linkPath, linkTarget, current)
	return false
}

func (r *directoryIndexer) recordBoundaryViolation(linkPath, linkTarget, resolvedTarget string) {
	r.boundaryViolations = append(r.boundaryViolations, SymlinkBoundaryViolation{
		LinkPath:       linkPath,
		LinkTarget:     linkTarget,
		ResolvedTarget: resolvedTarget,
		Root:           r.path,
	})

	log.WithFields(
		"symlink", linkPath,
		"target", linkTarget,
		"resolved", resolvedTarget,
		"root", r.path,
	).Warn("refusing to follow symlink: resolved target is outside of the scan root")
}
