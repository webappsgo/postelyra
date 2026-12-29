package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// DataConfig controls external security datasets stored outside the binary.
type DataConfig struct {
	CVE   CVEDataConfig   `yaml:"cve"`
	Trivy TrivyDataConfig `yaml:"trivy"`
}

type CVEDataConfig struct {
	Source      string  `yaml:"source"`
	FilterByCPE Boolean `yaml:"filter_by_cpe"`
	APIKey      string  `yaml:"api_key" json:"-"`
}

type TrivyDataConfig struct {
	Enabled Boolean `yaml:"enabled"`
	Source  string  `yaml:"source"`
}

func migrateCVESecrets(configPath string) error {
	paths := []string{configPath}
	dropIns, err := filepath.Glob(filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "*.yml"))
	if err != nil {
		return err
	}
	paths = append(paths, dropIns...)
	dropIns, err = filepath.Glob(filepath.Join(configAreaDirectory(filepath.Dir(configPath)), "*.yaml"))
	if err != nil {
		return err
	}
	paths = append(paths, dropIns...)
	for _, path := range paths {
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("NVD API key source %s is not a regular file", filepath.Base(path))
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var values map[string]any
		if err := yaml.Unmarshal(data, &values); err != nil {
			continue
		}
		dataValues, _ := values["data"].(map[string]any)
		cveValues, _ := dataValues["cve"].(map[string]any)
		if _, exists := cveValues["api_key"]; !exists {
			continue
		}
		delete(cveValues, "api_key")
		encoded, err := yaml.Marshal(values)
		if err != nil {
			return err
		}
		if err := writePrivateConfig(path, encoded); err != nil {
			return fmt.Errorf("rewrite %s: %w", filepath.Base(path), err)
		}
	}
	return nil
}
