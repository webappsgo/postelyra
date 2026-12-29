package config

import (
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/webappsgo/postelyra/src/paths"
	"gopkg.in/yaml.v3"
)

var dropInState = struct {
	sync.Mutex
	base  map[string][]byte
	files map[string][]byte
}{base: make(map[string][]byte), files: make(map[string][]byte)}

var legacyAreaWarnings sync.Map
var configConflictState atomic.Bool

// ConfigConflictDetected reports whether the current configuration contains
// unresolved legacy aliases that require operator attention.
func ConfigConflictDetected() bool {
	return configConflictState.Load()
}

func warnConfigOnce(key, message string, args ...any) {
	if _, loaded := legacyAreaWarnings.LoadOrStore(key, struct{}{}); !loaded {
		slog.Warn(message, args...)
	}
}

// configAreaDirectory migrates the former yaml.d directory or reads it in
// place when the configuration directory cannot be renamed.
func configAreaDirectory(configDirectory string) string {
	current := filepath.Join(configDirectory, "server.d")
	legacy := filepath.Join(configDirectory, "yaml.d")
	currentInfo, currentErr := os.Lstat(current)
	legacyInfo, legacyErr := os.Lstat(legacy)
	if legacyErr == nil {
		if currentErr == nil {
			warnConfigOnce(configDirectory+"/both", "legacy yaml.d directory is ignored because server.d exists", "directory", legacy)
			return current
		}
		if os.IsNotExist(currentErr) {
			if legacyInfo.IsDir() && legacyInfo.Mode()&os.ModeSymlink == 0 {
				if err := os.Rename(legacy, current); err == nil {
					return current
				}
			}
			if legacyInfo.IsDir() && legacyInfo.Mode()&os.ModeSymlink == 0 {
				warnConfigOnce(configDirectory+"/readonly", "configuration directory is read-only; reading legacy yaml.d as server.d", "directory", legacy)
				return legacy
			}
		}
	}
	if currentErr == nil && currentInfo != nil {
		return current
	}
	if legacyErr == nil && legacyInfo != nil && legacyInfo.IsDir() && legacyInfo.Mode()&os.ModeSymlink == 0 {
		warnConfigOnce(configDirectory+"/readonly", "configuration directory is read-only; reading legacy yaml.d as server.d", "directory", legacy)
		return legacy
	}
	return current
}

// ConfigAreaDirectory returns the active configuration drop-in directory.
func ConfigAreaDirectory(configDirectory string) string {
	return configAreaDirectory(configDirectory)
}

// AuditPermissionSettings contains the only values permitted in the
// pre-drop audit-log configuration peek.
type AuditPermissionSettings struct {
	File         string
	Group        string
	FileInvalid  bool
	GroupInvalid bool
}

// PeekAuditPermissionSettings reads only log.audit.file and log.audit.group
// from the base configuration and ordered drop-ins. Other values are ignored.
func PeekAuditPermissionSettings(basePath string) AuditPermissionSettings {
	settings := AuditPermissionSettings{File: "audit.log"}
	data, err := os.ReadFile(basePath)
	if err == nil {
		applyAuditPermissionDocument(data, &settings)
	}

	areaDir := configAreaDirectory(filepath.Dir(basePath))
	entries, err := os.ReadDir(areaDir)
	if err != nil {
		return settings
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(left, right int) bool {
		if names[left] == "cluster.yml" {
			return false
		}
		if names[right] == "cluster.yml" {
			return true
		}
		return names[left] < names[right]
	})
	for _, name := range names {
		path := filepath.Join(areaDir, name)
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		data, err := os.ReadFile(path)
		if err == nil {
			applyAuditPermissionDocument([]byte(os.ExpandEnv(string(data))), &settings)
		}
	}
	return settings
}

func applyAuditPermissionDocument(data []byte, settings *AuditPermissionSettings) {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return
	}
	root := document.Content[0]
	logNode := mappingValue(root, "log")
	if logNode == nil {
		return
	}
	if logNode.Kind != yaml.MappingNode {
		settings.File, settings.Group = "audit.log", ""
		settings.FileInvalid, settings.GroupInvalid = true, true
		return
	}
	auditNode := mappingValue(logNode, "audit")
	if auditNode == nil {
		return
	}
	if auditNode.Kind != yaml.MappingNode {
		settings.File, settings.Group = "audit.log", ""
		settings.FileInvalid, settings.GroupInvalid = true, true
		return
	}
	applyAuditPermissionValue(mappingValue(auditNode, "file"), &settings.File, "audit.log", &settings.FileInvalid)
	applyAuditPermissionValue(mappingValue(auditNode, "group"), &settings.Group, "", &settings.GroupInvalid)
}

func applyAuditPermissionValue(node *yaml.Node, value *string, defaultValue string, invalid *bool) {
	if node == nil || node.Tag == "!!null" {
		return
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		*value = defaultValue
		*invalid = true
		return
	}
	*value = node.Value
	*invalid = false
}

// mergedConfigDocument loads server.yml followed by the ordered server.d drop-ins.
func mergedConfigDocument(basePath string, baseData []byte) (map[string]any, error) {
	return mergedConfigDocumentWithBaseState(basePath, baseData, false)
}

func mergedConfigDocumentWithBaseState(basePath string, baseData []byte, preserveBase bool) (map[string]any, error) {
	configConflictState.Store(false)
	if !preserveBase {
		baseData = migrateOverlayConfigFile(basePath, baseData)
	}
	baseData = normalizeBaseConfig(basePath, baseData)
	var merged map[string]any
	if err := decodeConfigMap(baseData, &merged); err != nil {
		return nil, fmt.Errorf("%s: %w", basePath, err)
	}
	canonicalizeLegacyOverlayMap(merged)
	canonicalizeLegacyLimitMap(merged, basePath)
	areaDir := configAreaDirectory(filepath.Dir(basePath))
	if info, statErr := os.Stat(areaDir); statErr == nil {
		if !info.IsDir() {
			return merged, nil
		}
		if err := os.Chmod(areaDir, 0700); err != nil {
			if info.Mode().Perm()&0077 != 0 {
				return nil, &paths.PrivatePathError{Path: areaDir, Mode: info.Mode(), Err: err}
			}
			warnConfigOnce(areaDir+"/mode", "using read-only configuration drop-in directory", "directory", areaDir)
		}
	} else if !os.IsNotExist(statErr) {
		return nil, statErr
	}
	entries, err := os.ReadDir(areaDir)
	if os.IsNotExist(err) {
		forgetDropIns(areaDir)
		return merged, nil
	}
	if err != nil {
		slog.Warn("cannot read configuration drop-in directory", "directory", areaDir, "error", err)
		return merged, nil
	}
	names := make([]string, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".bak") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".orig") {
			continue
		}
		if strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml") {
			names = append(names, name)
		}
	}
	sort.Slice(names, func(left, right int) bool {
		if names[left] == "cluster.yml" {
			return false
		}
		if names[right] == "cluster.yml" {
			return true
		}
		return names[left] < names[right]
	})
	areaKey, err := filepath.Abs(areaDir)
	if err != nil {
		areaKey = filepath.Clean(areaDir)
	}
	active := make(map[string]struct{}, len(names))
	for _, name := range names {
		active[name] = struct{}{}
	}
	dropInState.Lock()
	for key := range dropInState.files {
		if filepath.Dir(key) == areaKey {
			if _, present := active[filepath.Base(key)]; !present {
				delete(dropInState.files, key)
			}
		}
	}
	dropInState.Unlock()
	for _, name := range names {
		path := filepath.Join(areaDir, name)
		linkInfo, err := os.Lstat(path)
		if err != nil {
			continue
		}
		info, err := os.Stat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if linkInfo.Mode()&os.ModeSymlink == 0 {
			if err := os.Chmod(path, 0600); err != nil {
				if info.Mode().Perm()&0077 != 0 {
					return nil, &paths.PrivatePathError{Path: path, Mode: info.Mode(), Err: err}
				}
				warnConfigOnce(path+"/mode", "using read-only configuration drop-in", "file", path)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			slog.Warn("skipping unreadable configuration drop-in", "file", path, "error", err)
			mergeLastGoodDropIn(merged, path)
			continue
		}
		var next map[string]any
		expanded := []byte(os.ExpandEnv(string(data)))
		if err := decodeConfigMap(expanded, &next); err != nil {
			slog.Warn("skipping malformed configuration drop-in", "file", path, "error", err)
			mergeLastGoodDropIn(merged, path)
			continue
		}
		if linkInfo.Mode()&os.ModeSymlink == 0 {
			data = migrateOverlayConfigFile(path, data)
		}
		expanded = []byte(os.ExpandEnv(string(data)))
		if err := decodeConfigMap(expanded, &next); err != nil {
			slog.Warn("cannot migrate legacy overlay settings; using legacy values", "file", path, "error", err)
		}
		canonicalizeLegacyOverlayMap(next)
		canonicalizeLegacyLimitMap(next, path)
		rememberDropIn(path, data)
		mergeDropInDocument(merged, next, expanded, path)
		slog.Info("loaded configuration drop-in", "file", path)
	}
	return merged, nil
}

func migrateOverlayConfigFile(path string, data []byte) []byte {
	return migrateOverlayConfigFileWithWriter(path, data, writePrivateConfig)
}

func migrateOverlayConfigFileWithWriter(path string, data []byte, write func(string, []byte) error) []byte {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return data
	}
	root := document.Content[0]
	server := mappingValue(root, "server")
	changed := false
	if server != nil && server.Kind == yaml.MappingNode {
		for _, name := range []string{"tor", "i2p"} {
			legacy := mappingValue(server, name)
			if legacy == nil {
				continue
			}
			canonical := mappingValue(root, name)
			if legacy.Kind != yaml.MappingNode || (canonical != nil && canonical.Kind != yaml.MappingNode) {
				continue
			}
			if canonical == nil {
				canonical = ensureMapping(root, name)
			}
			mergeLegacyYAMLMapping(canonical, legacy)
			removeMappingValue(server, name)
			changed = true
		}
	}
	limitChanged, conflict := migrateLegacyLimitYAML(root, path)
	changed = changed || limitChanged
	if conflict {
		configConflictState.Store(true)
	}
	if !changed {
		return data
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return data
	}
	backupPath := path + ".bak"
	backup, err := os.OpenFile(backupPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err == nil {
		err = backup.Chmod(0600)
		if err == nil {
			_, err = backup.Write(data)
		}
		if closeErr := backup.Close(); err == nil {
			err = closeErr
		}
	}
	if err == nil {
		err = write(path, encoded)
	}
	if err != nil {
		warnConfigOnce(path+"/legacy-overlay", "could not persist legacy overlay migration; reading legacy values for this start", "file", path, "error", err)
		return data
	}
	slog.Info("migrated legacy overlay configuration", "file", path)
	return encoded
}

type legacyLimitOrigin struct {
	parent *yaml.Node
	key    *yaml.Node
	value  *yaml.Node
	index  int
}

func migrateLegacyLimitYAML(root *yaml.Node, file string) (bool, bool) {
	server := mappingValue(root, "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return false, false
	}
	aliases := []string{"rate_limit", "limits"}
	canonical := mappingValue(root, "limit")
	if canonical != nil && canonical.Kind != yaml.MappingNode {
		warnConfigOnce(file+"/limit-shape", "canonical limit configuration is not a mapping; legacy aliases remain unchanged", "file", filepath.Base(file), "key", "limit")
		return false, false
	}
	if canonical == nil {
		canonical = ensureMapping(root, "limit")
	}
	canonicalValues := make(map[string]bool)
	if canonical != nil {
		collectCanonicalLimitPaths(canonical, nil, canonicalValues)
	}
	origins := make(map[string]legacyLimitOrigin)
	changed, conflict := false, false
	sections := make(map[string]*yaml.Node)
	for _, alias := range aliases {
		section := mappingValue(server, alias)
		if section == nil {
			continue
		}
		sections[alias] = section
		if section.Kind != yaml.MappingNode {
			warnConfigOnce(file+"/"+alias+"-shape", "legacy limit configuration is not a mapping; leaving it unchanged", "file", filepath.Base(file), "key", "server."+alias)
			continue
		}
		aliasChanged, aliasConflict := migrateLegacyLimitSection(section, canonical, alias, nil, canonicalValues, origins, file)
		changed = changed || aliasChanged
		conflict = conflict || aliasConflict
	}
	for _, alias := range aliases {
		section := sections[alias]
		if section == nil {
			continue
		}
		pruneEmptyYAMLMaps(section)
		if len(section.Content) == 0 {
			removeMappingValue(server, alias)
			changed = true
		}
	}
	if len(canonical.Content) == 0 {
		removeMappingValue(root, "limit")
	}
	return changed, conflict
}

func migrateLegacyLimitSection(source, destination *yaml.Node, alias string, prefix []string, canonicalValues map[string]bool, origins map[string]legacyLimitOrigin, file string) (bool, bool) {
	changed, conflict := false, false
	for index := 0; index+1 < len(source.Content); {
		key, value := source.Content[index], source.Content[index+1]
		path := append(append([]string(nil), prefix...), key.Value)
		if obsoleteLegacyLimitKey(alias, path) {
			warnConfigOnce(file+"/"+alias+"/"+strings.Join(path, "."), "obsolete limit configuration key was removed", "file", filepath.Base(file), "key", "server."+alias+"."+strings.Join(path, "."))
			source.Content = append(source.Content[:index], source.Content[index+2:]...)
			changed = true
			continue
		}
		if !knownLegacyLimitKey(path, value) {
			if value.Kind == yaml.MappingNode {
				childChanged, childConflict := migrateLegacyLimitSection(value, destination, alias, path, canonicalValues, origins, file)
				changed = changed || childChanged
				conflict = conflict || childConflict
			} else {
				warnConfigOnce(file+"/"+alias+"/"+strings.Join(path, "."), "unknown legacy limit key was preserved", "file", filepath.Base(file), "key", "server."+alias+"."+strings.Join(path, "."))
			}
			index += 2
			continue
		}
		if value.Kind == yaml.MappingNode {
			current := mappingValue(destination, key.Value)
			if current == nil {
				current = ensureMapping(destination, key.Value)
			}
			if current.Kind != yaml.MappingNode {
				warnConfigOnce(file+"/limit-shape/"+key.Value, "legacy limit key conflicts with a non-mapping canonical value", "file", filepath.Base(file), "key", "limit."+key.Value)
				index += 2
				continue
			}
			childChanged, childConflict := migrateLegacyLimitSection(value, current, alias, path, canonicalValues, origins, file)
			changed = changed || childChanged
			conflict = conflict || childConflict
			index += 2
			continue
		}
		destinationValue := mappingValue(destination, key.Value)
		if destinationValue != nil {
			pathKey := strings.Join(path, ".")
			if canonicalValues[pathKey] {
				source.Content = append(source.Content[:index], source.Content[index+2:]...)
				changed = true
				continue
			}
			origin, fromAlias := origins[pathKey]
			if !fromAlias || !sameYAMLValue(destinationValue, value) {
				if fromAlias {
					removeMappingValue(destination, key.Value)
					insertYAMLMappingPair(origin.parent, origin.index, origin.key, origin.value)
					delete(origins, pathKey)
					changed = true
				}
				conflict = true
				configConflictState.Store(true)
				warnConfigOnce(file+"/limit-conflict/"+pathKey, "conflicting legacy limit aliases were preserved and neither value was applied", "file", filepath.Base(file), "keys", "server.rate_limit."+pathKey+", server.limits."+pathKey)
				index += 2
				continue
			}
			source.Content = append(source.Content[:index], source.Content[index+2:]...)
			changed = true
			continue
		}
		pathKey := strings.Join(path, ".")
		if !canonicalValues[pathKey] {
			origins[pathKey] = legacyLimitOrigin{parent: source, key: key, value: value, index: index}
		}
		destination.Content = append(destination.Content, key, value)
		source.Content = append(source.Content[:index], source.Content[index+2:]...)
		changed = true
	}
	return changed, conflict
}

func knownLegacyLimitKey(path []string, value *yaml.Node) bool {
	if len(path) == 1 {
		switch path[0] {
		case "read", "write", "health", "strict", "auth_failures", "file_upload":
			return value.Kind == yaml.MappingNode
		case "global_burst", "max_body_size", "max_active_requests", "read_timeout", "write_timeout", "idle_timeout":
			return value.Kind != yaml.MappingNode && value.Kind != yaml.SequenceNode
		}
	}
	if len(path) == 2 && path[0] == "auth_failures" && (path[1] == "prefix_requests" || path[1] == "global_requests") {
		return value.Kind != yaml.MappingNode && value.Kind != yaml.SequenceNode
	}
	if len(path) == 2 && (path[0] == "read" || path[0] == "write" || path[0] == "health" || path[0] == "strict" || path[0] == "auth_failures" || path[0] == "file_upload") {
		return (path[1] == "requests" || path[1] == "window") && value.Kind != yaml.MappingNode && value.Kind != yaml.SequenceNode
	}
	return false
}

func obsoleteLegacyLimitKey(alias string, path []string) bool {
	if len(path) == 1 {
		return path[0] == "enabled" || path[0] == "requests" || path[0] == "window" || path[0] == "auth"
	}
	return false
}

func collectCanonicalLimitPaths(node *yaml.Node, prefix []string, paths map[string]bool) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index], node.Content[index+1]
		path := append(append([]string(nil), prefix...), key.Value)
		if value.Kind == yaml.MappingNode {
			collectCanonicalLimitPaths(value, path, paths)
		} else {
			paths[strings.Join(path, ".")] = true
		}
	}
}

func pruneEmptyYAMLMaps(node *yaml.Node) {
	if node == nil || node.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(node.Content); {
		value := node.Content[index+1]
		pruneEmptyYAMLMaps(value)
		if value.Kind == yaml.MappingNode && len(value.Content) == 0 {
			node.Content = append(node.Content[:index], node.Content[index+2:]...)
			continue
		}
		index += 2
	}
}

func sameYAMLValue(left, right *yaml.Node) bool {
	var leftValue, rightValue any
	return left.Decode(&leftValue) == nil && right.Decode(&rightValue) == nil && reflect.DeepEqual(leftValue, rightValue)
}

func insertYAMLMappingPair(parent *yaml.Node, index int, key, value *yaml.Node) {
	if index < 0 || index > len(parent.Content) {
		index = len(parent.Content)
	}
	if index%2 != 0 {
		index--
	}
	parent.Content = append(parent.Content, nil, nil)
	copy(parent.Content[index+2:], parent.Content[index:len(parent.Content)-2])
	parent.Content[index], parent.Content[index+1] = key, value
}

func canonicalizeLegacyLimitMap(root map[string]any, file string) {
	if canonical, exists := root["limit"]; exists {
		if _, ok := canonical.(map[string]any); !ok {
			warnConfigOnce(file+"/limit-shape", "canonical limit configuration is not a mapping; legacy values remain active for this start", "file", filepath.Base(file), "key", "limit")
			return
		}
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return
	}
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return
	}
	changed, conflict := migrateLegacyLimitYAML(document.Content[0], file)
	if conflict {
		configConflictState.Store(true)
	}
	if changed {
		var normalized map[string]any
		if document.Decode(&normalized) != nil {
			return
		}
		for key := range root {
			delete(root, key)
		}
		for key, value := range normalized {
			root[key] = value
		}
	}
	if server, ok := root["server"].(map[string]any); ok {
		delete(server, "rate_limit")
		delete(server, "limits")
	}
}

func applyCanonicalLimitRuntimeSettings(root map[string]any) {
	limit, ok := root["limit"].(map[string]any)
	if !ok {
		return
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		server = make(map[string]any)
		root["server"] = server
	}
	rateLimit, ok := server["rate_limit"].(map[string]any)
	if !ok {
		rateLimit = make(map[string]any)
		server["rate_limit"] = rateLimit
	}
	for _, class := range []string{"read", "write", "health", "strict", "auth_failures"} {
		if value, exists := limit[class]; exists {
			rateLimit[class] = value
		}
	}
	for _, key := range []string{"global_burst"} {
		if value, exists := limit[key]; exists {
			rateLimit[key] = value
		}
	}
	if authFailures, ok := limit["auth_failures"].(map[string]any); ok {
		current, _ := rateLimit["auth_failures"].(map[string]any)
		if current == nil {
			current = make(map[string]any)
			rateLimit["auth_failures"] = current
		}
		for _, key := range []string{"prefix_requests", "global_requests"} {
			if value, exists := authFailures[key]; exists {
				current[key] = value
			}
		}
	}
	if fileUpload, exists := limit["file_upload"]; exists {
		rateLimit["file_upload"] = fileUpload
	}
	legacyLimits, ok := server["limits"].(map[string]any)
	if !ok {
		legacyLimits = make(map[string]any)
		server["limits"] = legacyLimits
	}
	for _, key := range []string{"max_body_size", "max_active_requests", "read_timeout", "write_timeout", "idle_timeout"} {
		if value, exists := limit[key]; exists {
			legacyLimits[key] = value
		}
	}
}

func mergeLegacyYAMLMapping(canonical, legacy *yaml.Node) {
	for index := 0; index+1 < len(legacy.Content); index += 2 {
		key, value := legacy.Content[index], legacy.Content[index+1]
		current := mappingValue(canonical, key.Value)
		if current == nil {
			canonical.Content = append(canonical.Content, key, value)
		} else if current.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeLegacyYAMLMapping(current, value)
		}
	}
}

func removeMappingValue(mapping *yaml.Node, name string) {
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		if mapping.Content[index].Value == name {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return
		}
	}
}

func canonicalizeLegacyOverlayMap(root map[string]any) {
	server, ok := root["server"].(map[string]any)
	if !ok {
		return
	}
	for _, name := range []string{"tor", "i2p"} {
		legacy, ok := server[name].(map[string]any)
		if !ok {
			continue
		}
		canonical, _ := root[name].(map[string]any)
		if canonical == nil {
			canonical = make(map[string]any)
			root[name] = canonical
		}
		mergeMissingConfigMap(canonical, legacy)
		delete(server, name)
	}
}

func mergeMissingConfigMap(destination, source map[string]any) {
	for key, value := range source {
		current, exists := destination[key]
		if !exists {
			destination[key] = value
			continue
		}
		currentMap, currentIsMap := current.(map[string]any)
		valueMap, valueIsMap := value.(map[string]any)
		if currentIsMap && valueIsMap {
			mergeMissingConfigMap(currentMap, valueMap)
		}
	}
}

func mergeDropInDocument(merged, next map[string]any, data []byte, file string) {
	for _, resetPath := range nullConfigResetPaths(data) {
		canonicalPath := canonicalLimitResetPath(resetPath)
		deleteConfigPath(merged, canonicalPath)
		deleteConfigPath(merged, resetPath)
		deleteCanonicalLimitRuntimePath(merged, canonicalPath)
		deleteConfigPath(next, resetPath)
		key := strings.Join(resetPath, ".")
		slog.Debug("configuration value reset to default", "key", key, "file", file)
	}
	for _, key := range overriddenConfigKeys(merged, next, nil) {
		slog.Debug("configuration value overridden", "key", key, "file", file)
	}
	mergeConfigMaps(merged, next, nil)
}

func canonicalLimitResetPath(path []string) []string {
	if len(path) >= 2 && path[0] == "server" && (path[1] == "rate_limit" || path[1] == "limits") {
		return append([]string{"limit"}, path[2:]...)
	}
	if len(path) > 0 && (path[0] == "rate_limit" || path[0] == "limits") {
		return append([]string{"limit"}, path[1:]...)
	}
	return path
}

func deleteCanonicalLimitRuntimePath(root map[string]any, path []string) {
	if len(path) == 1 && path[0] == "limit" {
		if server, ok := root["server"].(map[string]any); ok {
			delete(server, "rate_limit")
			delete(server, "limits")
		}
		return
	}
	if len(path) < 2 || path[0] != "limit" {
		return
	}
	server, ok := root["server"].(map[string]any)
	if !ok {
		return
	}
	runtimeKey := "rate_limit"
	if path[1] == "max_body_size" || path[1] == "read_timeout" || path[1] == "write_timeout" || path[1] == "idle_timeout" {
		runtimeKey = "limits"
	}
	deleteConfigPath(server, append([]string{runtimeKey}, path[1:]...))
}

func normalizeBaseConfig(path string, data []byte) []byte {
	var decoded map[string]any
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	if err := decodeConfigMap(data, &decoded); err == nil {
		dropInState.Lock()
		dropInState.base[key] = append([]byte(nil), data...)
		dropInState.Unlock()
		return data
	} else {
		slog.Warn("invalid base configuration; retaining last known good file", "file", path, "error", err)
	}
	dropInState.Lock()
	previous := append([]byte(nil), dropInState.base[key]...)
	dropInState.Unlock()
	if len(previous) != 0 {
		return previous
	}
	return []byte("{}\n")
}

func lastKnownGoodBaseConfig(path string) []byte {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	dropInState.Lock()
	data := append([]byte(nil), dropInState.base[key]...)
	dropInState.Unlock()
	return data
}

func rememberDropIn(path string, data []byte) {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	dropInState.Lock()
	dropInState.files[key] = append([]byte(nil), data...)
	dropInState.Unlock()
}

func mergeLastGoodDropIn(merged map[string]any, path string) {
	key, err := filepath.Abs(path)
	if err != nil {
		key = filepath.Clean(path)
	}
	dropInState.Lock()
	data := append([]byte(nil), dropInState.files[key]...)
	dropInState.Unlock()
	if len(data) == 0 {
		return
	}
	var previous map[string]any
	expanded := []byte(os.ExpandEnv(string(data)))
	if err := decodeConfigMap(expanded, &previous); err != nil {
		return
	}
	slog.Info("using last known good configuration drop-in", "file", path)
	mergeDropInDocument(merged, previous, expanded, path)
}

func forgetDropIns(areaDir string) {
	areaKey, err := filepath.Abs(areaDir)
	if err != nil {
		areaKey = filepath.Clean(areaDir)
	}
	dropInState.Lock()
	for key := range dropInState.files {
		if filepath.Dir(key) == areaKey {
			delete(dropInState.files, key)
		}
	}
	dropInState.Unlock()
}

func overriddenConfigKeys(old, next map[string]any, path []string) []string {
	var keys []string
	for key, value := range next {
		previous, exists := old[key]
		if !exists {
			continue
		}
		oldMap, oldIsMap := previous.(map[string]any)
		newMap, newIsMap := value.(map[string]any)
		if oldIsMap && newIsMap {
			keys = append(keys, overriddenConfigKeys(oldMap, newMap, append(path, key))...)
			continue
		}
		keys = append(keys, strings.Join(append(path, key), "."))
	}
	return keys
}

func ensurePrivateFile(path string) error {
	return paths.EnforcePrivateFile(path)
}

func decodeConfigMap(data []byte, result *map[string]any) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Content) == 0 {
		*result = map[string]any{}
		return nil
	}
	if err := validateConfigNode(doc.Content[0], ""); err != nil {
		return err
	}
	removeNullConfigValues(doc.Content[0])
	if err := doc.Decode(result); err != nil {
		return err
	}
	if *result == nil {
		*result = map[string]any{}
	}
	return nil
}

func decodeConfigWithDefaults(data []byte, cfg *Config, file string) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		slog.Warn("invalid typed configuration; using built-in defaults", "file", filepath.Base(file), "error", err)
		*cfg = *defaultConfig()
		return
	}
	var runtimeValues map[string]any
	if err := document.Decode(&runtimeValues); err == nil {
		applyCanonicalLimitRuntimeSettings(runtimeValues)
		if encoded, marshalErr := yaml.Marshal(runtimeValues); marshalErr == nil {
			var runtimeDocument yaml.Node
			if yaml.Unmarshal(encoded, &runtimeDocument) == nil && len(runtimeDocument.Content) == 1 && runtimeDocument.Content[0].Kind == yaml.MappingNode {
				document = runtimeDocument
			}
		}
	}
	for attempts := 0; attempts < 256; attempts++ {
		candidate := defaultConfig()
		if err := document.Decode(candidate); err == nil {
			candidate.Server.Database = candidate.Database
			candidate.Server.Security = candidate.Security
			candidate.Server.Tor = candidate.Tor
			candidate.Server.I2P = candidate.I2P
			*cfg = *candidate
			return
		} else {
			typeErr, ok := err.(*yaml.TypeError)
			if !ok {
				slog.Warn("invalid typed configuration; using built-in defaults", "file", filepath.Base(file), "error", err)
				*cfg = *defaultConfig()
				return
			}
			changed := false
			for _, issue := range typeErr.Errors {
				fields := strings.Fields(issue)
				if len(fields) < 2 || fields[0] != "line" {
					continue
				}
				line, parseErr := strconv.Atoi(strings.TrimSuffix(fields[1], ":"))
				if parseErr != nil {
					continue
				}
				if key, removed := removeInvalidConfigLine(document.Content[0], line, ""); removed {
					changed = true
					slog.Warn("invalid configuration value; using setting default", "file", filepath.Base(file), "setting", key, "line", line)
				}
			}
			if !changed {
				slog.Warn("invalid typed configuration; using built-in defaults", "file", filepath.Base(file), "error", err)
				*cfg = *defaultConfig()
				return
			}
		}
	}
	slog.Warn("configuration has too many invalid values; using built-in defaults", "file", filepath.Base(file))
	*cfg = *defaultConfig()
}

func removeInvalidConfigLine(node *yaml.Node, line int, prefix string) (string, bool) {
	if node == nil {
		return "", false
	}
	switch node.Kind {
	case yaml.MappingNode:
		for index := 0; index+1 < len(node.Content); index += 2 {
			key, value := node.Content[index], node.Content[index+1]
			name := key.Value
			if prefix != "" {
				name = prefix + "." + name
			}
			if value.Line == line && value.Kind != yaml.MappingNode && value.Kind != yaml.SequenceNode {
				node.Content = append(node.Content[:index], node.Content[index+2:]...)
				return name, true
			}
			if path, removed := removeInvalidConfigLine(value, line, name); removed {
				return path, true
			}
		}
	case yaml.SequenceNode:
		for index, value := range node.Content {
			if value.Line == line && value.Kind != yaml.MappingNode && value.Kind != yaml.SequenceNode {
				node.Content = append(node.Content[:index], node.Content[index+1:]...)
				return prefix, true
			}
			if path, removed := removeInvalidConfigLine(value, line, prefix); removed {
				return path, true
			}
		}
	}
	return "", false
}

func nullConfigResetPaths(data []byte) [][]string {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 {
		return nil
	}
	var paths [][]string
	var visit func(*yaml.Node, []string)
	visit = func(node *yaml.Node, path []string) {
		switch node.Kind {
		case yaml.MappingNode:
			for index := 0; index+1 < len(node.Content); index += 2 {
				key, value := node.Content[index], node.Content[index+1]
				childPath := append(append([]string(nil), path...), key.Value)
				if value.Tag == "!!null" {
					paths = append(paths, childPath)
					continue
				}
				visit(value, childPath)
			}
		case yaml.SequenceNode:
			for _, child := range node.Content {
				if child.Tag == "!!null" {
					paths = append(paths, append([]string(nil), path...))
					continue
				}
				childPath := path
				if child.Kind == yaml.MappingNode {
					if name := mappingValue(child, "name"); name != nil && name.Kind == yaml.ScalarNode && name.Tag == "!!str" {
						childPath = append(append([]string(nil), path...), "@name="+name.Value)
					} else if containsNullConfigValue(child) {
						paths = append(paths, append([]string(nil), path...))
						continue
					}
				}
				visit(child, childPath)
			}
		}
	}
	visit(document.Content[0], nil)
	return paths
}

func containsNullConfigValue(node *yaml.Node) bool {
	if node.Tag == "!!null" {
		return true
	}
	for _, child := range node.Content {
		if containsNullConfigValue(child) {
			return true
		}
	}
	return false
}

func deleteConfigPath(values map[string]any, path []string) {
	if len(path) == 0 {
		return
	}
	if len(path) == 1 {
		delete(values, path[0])
		return
	}
	child, exists := values[path[0]]
	if !exists {
		return
	}
	switch value := child.(type) {
	case map[string]any:
		deleteConfigPath(value, path[1:])
	case []any:
		if !strings.HasPrefix(path[1], "@name=") {
			return
		}
		name := strings.TrimPrefix(path[1], "@name=")
		for _, item := range value {
			entry, ok := item.(map[string]any)
			if !ok || entry["name"] != name {
				continue
			}
			deleteConfigPath(entry, path[2:])
		}
	}
}

func removeNullConfigValues(node *yaml.Node) {
	if node.Kind == yaml.MappingNode {
		content := node.Content[:0]
		for i := 0; i+1 < len(node.Content); i += 2 {
			if node.Content[i+1].Tag == "!!null" {
				continue
			}
			removeNullConfigValues(node.Content[i+1])
			content = append(content, node.Content[i], node.Content[i+1])
		}
		node.Content = content
		return
	}
	for _, child := range node.Content {
		removeNullConfigValues(child)
	}
}

func validateConfigNode(node *yaml.Node, key string) error {
	if node.Tag == "!!null" {
		return nil
	}
	if node.Kind == yaml.MappingNode {
		seen := make(map[string]bool, len(node.Content)/2)
		for i := 0; i+1 < len(node.Content); i += 2 {
			k, v := node.Content[i], node.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Tag != "!!str" {
				return fmt.Errorf("line %d key %q: mapping keys must be strings", k.Line, key)
			}
			if seen[k.Value] {
				return fmt.Errorf("line %d key %q: duplicate key", k.Line, joinConfigKey(key, k.Value))
			}
			seen[k.Value] = true
			if err := validateConfigNode(v, joinConfigKey(key, k.Value)); err != nil {
				return err
			}
		}
	} else {
		for _, child := range node.Content {
			if err := validateConfigNode(child, key); err != nil {
				return err
			}
		}
	}
	return nil
}

func joinConfigKey(parent, child string) string {
	if parent == "" {
		return child
	}
	return parent + "." + child
}

func mergeConfigMaps(dst, src map[string]any, path []string) {
	for key, value := range src {
		old, exists := dst[key]
		if !exists {
			dst[key] = value
			continue
		}
		oldMap, oldIsMap := old.(map[string]any)
		newMap, newIsMap := value.(map[string]any)
		if oldIsMap && newIsMap {
			mergeConfigMaps(oldMap, newMap, append(path, key))
			continue
		}
		if isProviderPath(path, key) {
			if oldList, ok := old.([]any); ok {
				if newList, ok := value.([]any); ok {
					dst[key] = mergeProviderLists(oldList, newList)
					continue
				}
			}
		}
		dst[key] = value
	}
}

func isProviderPath(parent []string, key string) bool {
	return key == "providers" && len(parent) == 3 && parent[0] == "server" && parent[1] == "auth" && (parent[2] == "ldap" || parent[2] == "oidc" || parent[2] == "saml")
}

func mergeProviderLists(old, next []any) []any {
	result := append([]any(nil), old...)
	indexes := make(map[string]int, len(result))
	for i, item := range result {
		if entry, ok := item.(map[string]any); ok {
			if name, ok := entry["name"].(string); ok {
				indexes[name] = i
			}
		}
	}
	for _, item := range next {
		entry, ok := item.(map[string]any)
		if !ok {
			result = append(result, item)
			continue
		}
		name, ok := entry["name"].(string)
		if !ok {
			result = append(result, item)
			continue
		}
		if index, exists := indexes[name]; exists {
			previous, _ := result[index].(map[string]any)
			mergeConfigMaps(previous, entry, nil)
			continue
		}
		indexes[name] = len(result)
		result = append(result, item)
	}
	return result
}
