package directoryclassification

import (
	"os"
	"path/filepath"
)

// ResolveSymlink returns the lexical readlink target and the fully evaluated
// absolute target. The lexical target is cleaned but not resolved through
// intermediate links; EvalSymlinks covers multi-hop chains.
func ResolveSymlink(link string) (lexical string, resolved string, err error) {
	target, readErr := os.Readlink(link)
	if readErr != nil {
		return "", "", readErr
	}
	if !filepath.IsAbs(target) {
		target = filepath.Join(filepath.Dir(link), target)
	}
	lexical = filepath.Clean(target)

	evaluated, evalErr := filepath.EvalSymlinks(link)
	if evalErr != nil {
		return lexical, "", evalErr
	}
	return lexical, filepath.Clean(evaluated), nil
}
