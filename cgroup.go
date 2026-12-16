package main
import (
	"io/fs"
	"path/filepath"
	"syscall"
	"regexp"
	"strings"
)

func buildCgroupMap(root string) map[uint64]string {
	m := make(map[uint64]string)
	filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		// TODO 1: if err != nil || !d.IsDir(), return nil (only folders are cgroups!)
		if err != nil || !d.IsDir() {
			return nil
		}
		// TODO 2: info, err := d.Info() (if err != nil, return nil)
		info, err := d.Info()
		if err != nil {
			return nil
		}
		// TODO 3: stat, ok := info.Sys().(*syscall.Stat_t)
		stat, ok := info.Sys().(*syscall.Stat_t)
		if ok {
			m[stat.Ino] = path
		}
		return nil
	})
	return m
}

func extractPodUID(cgroupPath string) string {
	var podUIDRegex = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})`)
	match := podUIDRegex.FindStringSubmatch(cgroupPath)
	if len(match) < 2 {
		return ""
	}
	return strings.ReplaceAll(match[1], "_", "-")
}
