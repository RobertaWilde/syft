//go:build !windows

package fileresolver

import "syscall"

func deviceIDFromPath(path string) (deviceID, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return deviceID{}, err
	}
	return deviceID{id: uint64(stat.Dev), ok: true}, nil
}
