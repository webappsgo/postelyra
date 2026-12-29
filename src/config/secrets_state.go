package config

import (
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

var lastGoodSecrets = struct {
	sync.Mutex
	files map[string][]byte
}{files: make(map[string][]byte)}

func cachedSecrets(path string) ([]byte, bool) {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	lastGoodSecrets.Lock()
	defer lastGoodSecrets.Unlock()
	data, ok := lastGoodSecrets.files[key]
	return append([]byte(nil), data...), ok
}

func rememberGoodSecrets(path string, data []byte) {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	lastGoodSecrets.Lock()
	lastGoodSecrets.files[key] = append([]byte(nil), data...)
	lastGoodSecrets.Unlock()
}

func yamlErrorLine(err error) int {
	if err == nil {
		return 1
	}
	fields := strings.Fields(err.Error())
	for index, field := range fields {
		if field == "line" && index+1 < len(fields) {
			line, parseErr := strconv.Atoi(strings.TrimSuffix(fields[index+1], ":"))
			if parseErr == nil && line > 0 {
				return line
			}
		}
	}
	return 1
}
