package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strings"
	"time"

	appmetrics "github.com/webappsgo/postelyra/src/server/metrics"
)

type dashboardResources struct {
	cpuPercent       float64
	memoryPercent    float64
	memoryUsedBytes  uint64
	memoryTotalBytes uint64
	diskPercent      float64
	diskAvailable    uint64
	diskTotal        uint64
	unavailable      bool
}

func (s *Server) dashboardResourceSnapshot(ctx context.Context) dashboardResources {
	if err := ctx.Err(); err != nil {
		return dashboardResources{unavailable: true}
	}
	diskPath := "/"
	if s.applicationPaths != nil && s.applicationPaths.Data != "" {
		diskPath = s.applicationPaths.Data
	}
	snapshot, err := appmetrics.ReadSystemSnapshot(ctx, diskPath, nil)
	if !finiteDashboardMetric(snapshot.CPUPercent) || !finiteDashboardMetric(snapshot.MemoryPercent) || !finiteDashboardMetric(snapshot.DiskPercent) {
		err = errors.Join(err, errors.New("system resource readings are not finite"))
	}
	return dashboardResources{
		cpuPercent:       snapshot.CPUPercent,
		memoryPercent:    snapshot.MemoryPercent,
		memoryUsedBytes:  snapshot.MemoryUsedBytes,
		memoryTotalBytes: snapshot.MemoryTotalBytes,
		diskPercent:      snapshot.DiskPercent,
		diskAvailable:    snapshot.DiskTotalBytes - min(snapshot.DiskTotalBytes, snapshot.DiskUsedBytes),
		diskTotal:        snapshot.DiskTotalBytes,
		unavailable:      err != nil,
	}
}

func finiteDashboardMetric(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0)
}

func humanizeAuditAction(action string) string {
	words := strings.Fields(strings.NewReplacer(".", " ", "_", " ", "-", " ").Replace(action))
	for index, word := range words {
		runes := []rune(word)
		if len(runes) > 0 {
			runes[0] = []rune(strings.ToUpper(string(runes[0])))[0]
			words[index] = string(runes)
		}
	}
	return strings.Join(words, " ")
}

func (s *Server) dashboardRecentActivity(r *http.Request) []string {
	if s.db == nil || !s.db.HasServerStore() {
		return []string{"Audit activity is unavailable while the database is disconnected."}
	}
	activity := make([]string, 0, 8)
	err := serverRows(r.Context(), s.db, `SELECT timestamp, action, actor_type, actor_id, target_type, target_id, success FROM audit_log ORDER BY timestamp DESC, id DESC LIMIT 8`, nil, func(rows *sql.Rows) error {
		for rows.Next() {
			var timestamp int64
			var action, actorType, actorID, targetType, targetID string
			var success bool
			if err := rows.Scan(&timestamp, &action, &actorType, &actorID, &targetType, &targetID, &success); err != nil {
				return err
			}
			actor := strings.TrimSpace(strings.Join([]string{actorType, actorID}, ":"))
			target := strings.TrimSpace(strings.Join([]string{targetType, targetID}, ":"))
			result := "completed"
			if !success {
				result = "failed"
			}
			line := s.formatPageTime(r, time.Unix(timestamp, 0).UTC(), false) + " " + humanizeAuditAction(action) + " — " + result
			if actor != ":" && actor != "" {
				line += " by " + actor
			}
			if target != ":" && target != "" {
				line += " on " + target
			}
			activity = append(activity, line)
		}
		return rows.Err()
	})
	if err != nil {
		return []string{"Audit activity could not be read."}
	}
	if len(activity) == 0 {
		return []string{"No recent administrative activity."}
	}
	return activity
}

func (s *Server) dashboardScheduledTasks(r *http.Request) []string {
	if s.scheduler == nil {
		return []string{"The scheduler is unavailable."}
	}
	tasks := s.scheduler.TaskStatuses()
	sort.Slice(tasks, func(i, j int) bool {
		if tasks[i].NextRun.IsZero() {
			return false
		}
		if tasks[j].NextRun.IsZero() {
			return true
		}
		return tasks[i].NextRun.Before(tasks[j].NextRun)
	})
	lines := make([]string, 0, 5)
	for _, task := range tasks {
		if !task.Enabled || task.NextRun.IsZero() {
			continue
		}
		lines = append(lines, fmt.Sprintf("%s — %s", task.Name, s.formatPageTime(r, task.NextRun, false)))
		if len(lines) == 5 {
			break
		}
	}
	if len(lines) == 0 {
		return []string{"No enabled tasks are scheduled."}
	}
	return lines
}
