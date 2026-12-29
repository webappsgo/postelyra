package server

import (
	"os"
	"path/filepath"

	"github.com/webappsgo/postelyra/src/logger"
)

func (s *Server) wellKnownOverride(name string) ([]byte, bool) {
	if name != "security.txt" && name != "llms.txt" {
		return nil, false
	}
	if s.applicationPaths == nil || s.applicationPaths.Data == "" {
		return nil, false
	}
	root := filepath.Join(s.applicationPaths.Data, "web", ".well-known")
	if info, err := os.Lstat(root); err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return nil, false
	}
	path := filepath.Join(root, name)
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 1<<20 {
		return nil, false
	}
	body, err := os.ReadFile(path)
	if err != nil {
		logger.Warnf("unable to read well-known operator override %s: %v", name, err)
		return nil, false
	}
	return body, true
}
