//go:build windows

package fileresolver

// Windows does not expose a portable unix-style device identifier through os.FileInfo, so device-boundary
// enforcement is a no-op there. Symlink root-containment checks still apply.
func deviceIDFromPath(_ string) (deviceID, error) {
	return deviceID{ok: false}, nil
}
