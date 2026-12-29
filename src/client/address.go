package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
)

type autodiscoverEnvelope struct {
	OK      bool `json:"ok"`
	Success bool `json:"success"`
	Data    struct {
		Name string   `json:"name"`
		URLs []string `json:"urls"`
	} `json:"data"`
}

func resolveServerAddress(f flags, cfgPath string, cfg *cliConfig, session *clusterSession, language string, required bool) error {
	cfg.addressRejected = false
	originalPrimary := cfg.Server.Primary
	primaryInvalid := cfg.Server.Primary != "" && validateServerURL(cfg.Server.Primary, language) != nil
	var candidates []string
	selectedOverride := f.server != ""
	if f.server != "" {
		candidates = append(candidates, f.server)
	} else {
		if envServer := strings.TrimSpace(os.Getenv("POSTELYRA_SERVER_PRIMARY")); envServer != "" {
			selectedOverride = true
			candidates = append(candidates, envServer)
		}
		if domain := strings.TrimSpace(os.Getenv("DOMAIN")); domain != "" {
			selectedOverride = true
			for _, host := range strings.Split(domain, ",") {
				host = strings.TrimSpace(host)
				if host == "" {
					continue
				}
				if !strings.Contains(host, "://") {
					port := strings.TrimSpace(os.Getenv("PORT"))
					if port != "" && !strings.Contains(host, ":") {
						host += ":" + port
					}
					scheme := "https://"
					if port == "80" {
						scheme = "http://"
					}
					host = scheme + host
				}
				candidates = append(candidates, host)
			}
		}
		candidates = append(candidates, cfg.Server.Primary)
		candidates = append(candidates, cfg.Server.Cluster...)
		candidates = append(candidates, OfficialSite)
	}
	client := &http.Client{Timeout: configuredTimeout(cfg), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var lastErr error
	lastCandidate := ""
	for index, candidate := range uniqueURLs(candidates) {
		lastCandidate = candidate
		if err := validateServerURL(candidate, language); err != nil {
			lastErr = err
			if selectedOverride && index == 0 {
				return fmt.Errorf("server %q: %w", candidate, err)
			}
			continue
		}
		request, err := http.NewRequest(http.MethodGet, autodiscoverURL(candidate), nil)
		if err != nil {
			lastErr = err
			continue
		}
		request.Header.Set("Accept", "application/json")
		request.Header.Set("User-Agent", fmt.Sprintf("%s-cli/%s", projectName, Version))
		if language != "" {
			request.Header.Set("Accept-Language", language)
		}
		response, err := client.Do(request)
		if err != nil {
			lastErr = err
			if selectedOverride && index == 0 {
				return fmt.Errorf("cannot discover server %q: %w", candidate, err)
			}
			continue
		}
		var envelope autodiscoverEnvelope
		decodeErr := json.NewDecoder(response.Body).Decode(&envelope)
		_ = response.Body.Close()
		if response.StatusCode < 200 || response.StatusCode >= 300 || decodeErr != nil || (!envelope.Success && !envelope.OK) || envelope.Data.Name != projectName {
			lastErr = errors.New(cliTranslate(language, "error_autodiscover_project"))
			if selectedOverride && index == 0 {
				return fmt.Errorf("server %q: %w", candidate, lastErr)
			}
			continue
		}
		if selectedOverride || originalPrimary == "" || primaryInvalid {
			cfg.runtimeServer = strings.TrimRight(candidate, "/")
			if f.server != "" && candidate != OfficialSite && (originalPrimary == "" || primaryInvalid) {
				cfg.Server.Primary = cfg.runtimeServer
				if err := saveConfig(cfgPath, cfg); err != nil {
					return fmt.Errorf("save discovered server: %w", err)
				}
			}
		}
		cfg.addressRejected = false
		if cfg.Server.Primary == "" && cfg.runtimeServer == "" {
			cfg.runtimeServer = strings.TrimRight(candidate, "/")
		}
		return nil
	}
	if lastErr != nil && originalPrimary != "" {
		cfg.addressRejected = true
	}
	if required && lastErr != nil {
		return fmt.Errorf("no usable postelyra server address: %s: %w", lastCandidate, lastErr)
	}
	if required && clientPrimary(cfg) == "" {
		return errors.New(cliTranslate(language, "error_no_server"))
	}
	return nil
}

func autodiscoverURL(base string) string {
	return strings.TrimRight(base, "/") + "/api/autodiscover"
}
