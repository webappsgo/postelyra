package config

import (
	"fmt"
	"net"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// UpdateNetworkSettings validates and atomically stores listener and proxy settings.
func UpdateNetworkSettings(address string, port int, trustedProxies []string) (bool, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	address = strings.TrimSpace(address)
	if net.ParseIP(strings.Trim(address, "[]")) == nil {
		return false, fmt.Errorf("listen address must be an IP address")
	}
	if port < 1 || port > 65535 {
		return false, fmt.Errorf("port must be between 1 and 65535")
	}
	proxies := make([]string, 0, len(trustedProxies))
	seen := make(map[string]struct{}, len(trustedProxies))
	for _, value := range trustedProxies {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if ip := net.ParseIP(value); ip != nil {
			value = ip.String()
		} else {
			_, network, err := net.ParseCIDR(value)
			if err != nil {
				return false, fmt.Errorf("trusted proxy %q is not an IP address or CIDR", value)
			}
			value = network.String()
		}
		if _, exists := seen[value]; !exists {
			seen[value] = struct{}{}
			proxies = append(proxies, value)
		}
	}
	path := GetConfigPath()
	if path == "" {
		return false, fmt.Errorf("configuration path is not initialized")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() > 2<<20 {
		return false, fmt.Errorf("configuration path must be a supported regular file")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return false, fmt.Errorf("read configuration: %w", err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return false, fmt.Errorf("configuration root must be a YAML mapping")
	}
	root := document.Content[0]
	if node := mappingValue(root, "server"); node != nil && node.Kind != yaml.MappingNode {
		return false, fmt.Errorf("server configuration must be a YAML mapping")
	}
	serverNode := ensureMapping(root, "server")
	setMappingScalar(serverNode, "address", address, "!!str")
	portValue, portTag := fmt.Sprintf("%d", port), "!!int"
	configStateMu.RLock()
	httpsPort := 0
	if globalConfig != nil {
		httpsPort = globalConfig.Server.HTTPSPort
	}
	configStateMu.RUnlock()
	if httpsPort > 0 {
		portValue, portTag = fmt.Sprintf("%d,%d", port, httpsPort), "!!str"
	}
	setMappingScalar(serverNode, "port", portValue, portTag)
	if portTag == "!!str" {
		mappingValue(serverNode, "port").Style = yaml.DoubleQuotedStyle
	}
	proxyNode, err := yamlValueNode(proxies)
	if err != nil {
		return false, fmt.Errorf("encode trusted proxies: %w", err)
	}
	setMappingNode(serverNode, "trusted_proxies", proxyNode)
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		return false, fmt.Errorf("encode configuration: %w", err)
	}
	if err := writePrivateConfig(path, encoded); err != nil {
		return false, fmt.Errorf("save configuration: %w", err)
	}
	configStateMu.Lock()
	previousAddress, previousPort := "", 0
	if globalConfig != nil {
		previousAddress, previousPort = globalConfig.Server.Address, globalConfig.Server.Port
		globalConfig.Server.Address = address
		globalConfig.Server.Port = port
		globalConfig.Server.TrustedProxies = append([]string(nil), proxies...)
	}
	configStateMu.Unlock()
	return previousAddress != address || previousPort != port, nil
}
