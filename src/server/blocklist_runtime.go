package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"time"

	"github.com/webappsgo/postelyra/src/blocklist"
	"github.com/webappsgo/postelyra/src/logger"
	"github.com/webappsgo/postelyra/src/securitydata"
)

func (s *Server) syncBlocklistTask() {
	if s.scheduler == nil {
		return
	}
	manager := s.blocklists
	if manager == nil || !manager.Config().AutoUpdate {
		s.scheduler.UnregisterTask("blocklist_update")
		return
	}
	s.scheduler.RegisterTask("blocklist_update", "Blocklist Update", "0 4 * * *", func(ctx context.Context) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if s.blocklists == nil {
			return nil
		}
		if !s.blocklists.Config().Enabled || !s.blocklists.Config().AutoUpdate {
			return nil
		}
		results := s.blocklists.UpdateAll(ctx, false)
		var failures []error
		for _, result := range results {
			switch result.Status {
			case "updated":
				logger.Audit("blocklist.updated", "system", map[string]any{"id": result.ID, "rule_count": result.RuleCount, "duration": result.Message})
			case "error":
				logger.Audit("blocklist.update_failed", "system", map[string]any{"id": result.ID, "error": result.ErrorCode})
				failures = append(failures, fmt.Errorf("%s: %s", result.ID, result.ErrorCode))
			}
		}
		return errors.Join(failures...)
	}, true)
}

func (s *Server) runBlocklistUpdate(ctx context.Context, request *http.Request, name string, force bool) ([]blocklist.UpdateResult, error) {
	if s.blocklists == nil {
		return nil, errors.New("blocklist manager is unavailable")
	}
	started := time.Now()
	var results []blocklist.UpdateResult
	if name == "" {
		results = s.blocklists.UpdateAll(ctx, force)
	} else {
		results = []blocklist.UpdateResult{s.blocklists.Update(ctx, name, force)}
	}
	for _, result := range results {
		switch result.Status {
		case "updated":
			s.auditRequest(request, "blocklist.updated", "", map[string]any{"id": result.ID, "rule_count": result.RuleCount, "duration": time.Since(started).String()})
		case "error":
			s.auditRequest(request, "blocklist.update_failed", "", map[string]any{"id": result.ID, "error": result.ErrorCode})
		}
	}
	return results, nil
}

func (s *Server) blocklistHealthSnapshot() map[string]string {
	if s.blocklists == nil {
		return nil
	}
	return s.blocklists.HealthChecks()
}

func (s *Server) securityDatasetHealthSnapshot() map[string]string {
	checks := s.blocklistHealthSnapshot()
	if s.applicationPaths == nil {
		return checks
	}
	if checks == nil {
		checks = make(map[string]string)
	}
	nvdDirectory := filepath.Join(s.applicationPaths.Security, "cve")
	now := time.Now().UTC()
	checks["cve_nvd"] = securitydata.DatasetStatus(filepath.Join(nvdDirectory, "nvd.json"), filepath.Join(nvdDirectory, ".last_updated"), now)
	if bool(s.cfg.Data.Trivy.Enabled) {
		trivyDirectory := filepath.Join(s.applicationPaths.Security, "trivy")
		checks["trivy_db"] = securitydata.FileDatasetStatus(filepath.Join(trivyDirectory, "trivy.db"), filepath.Join(trivyDirectory, ".last_updated"), now)
	}
	return checks
}
