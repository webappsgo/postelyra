package metrics

import (
	"encoding/json"
	"net/http"
)

type grafanaDashboard struct {
	ID            *int           `json:"id"`
	UID           string         `json:"uid"`
	Title         string         `json:"title"`
	Timezone      string         `json:"timezone"`
	SchemaVersion int            `json:"schemaVersion"`
	Version       int            `json:"version"`
	Refresh       string         `json:"refresh"`
	Time          map[string]any `json:"time"`
	Templating    map[string]any `json:"templating"`
	Panels        []grafanaPanel `json:"panels"`
}

type grafanaPanel struct {
	ID          int             `json:"id"`
	Title       string          `json:"title"`
	Type        string          `json:"type"`
	Datasource  map[string]any  `json:"datasource"`
	GridPos     map[string]int  `json:"gridPos"`
	Targets     []grafanaTarget `json:"targets"`
	Options     map[string]any  `json:"options,omitempty"`
	FieldConfig map[string]any  `json:"fieldConfig,omitempty"`
}

type grafanaTarget struct {
	Expr         string `json:"expr"`
	LegendFormat string `json:"legendFormat,omitempty"`
	RefID        string `json:"refId"`
}

// GrafanaHandler serves the importable Grafana 12 dashboard model.
func (m *Metrics) GrafanaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(m.dashboard())
	})
}

func (m *Metrics) dashboard() grafanaDashboard {
	metric := func(name string) string { return m.Prefix + "_" + name }
	datasource := map[string]any{"type": "prometheus", "uid": "${DS_PROMETHEUS}"}
	panels := []grafanaPanel{
		panel(1, "Request rate", "timeseries", datasource, `sum(rate(`+metric("http_requests_total")+`[5m]))`, "requests/s"),
		panel(2, "HTTP error rate", "timeseries", datasource, `sum(rate(`+metric("http_requests_total")+`{status=~"5.."}[5m]))`, "errors/s"),
		panel(3, "Request latency p95", "timeseries", datasource, `histogram_quantile(0.95, sum by (le) (rate(`+metric("http_request_duration_seconds_bucket")+`[5m])))`, "p95"),
		panel(4, "Active requests", "stat", datasource, metric("http_active_requests"), ""),
		panel(5, "Database queries", "timeseries", datasource, `sum by (operation) (rate(`+metric("db_queries_total")+`[5m]))`, "{{operation}}"),
		panel(6, "Database connections", "timeseries", datasource, metric("db_connections_open"), "open"),
		panel(7, "Cache hit rate", "timeseries", datasource, `sum(rate(`+metric("cache_hits_total")+`[5m])) / clamp_min(sum(rate(`+metric("cache_hits_total")+`[5m])) + sum(rate(`+metric("cache_misses_total")+`[5m])), 1)`, "hit rate"),
		panel(8, "Scheduler task runs", "timeseries", datasource, `sum by (task, status) (rate(`+metric("scheduler_tasks_total")+`[5m]))`, "{{task}} {{status}}"),
		panel(9, "System memory usage", "gauge", datasource, metric("system_memory_usage_percent"), ""),
		panel(10, "Go routines", "timeseries", datasource, metric("go_goroutines"), "goroutines"),
		panel(11, "Registered users", "stat", datasource, metric("users_total"), "users"),
		panel(12, "Active users", "stat", datasource, metric("users_active"), "users"),
		panel(13, "Active API tokens", "stat", datasource, metric("api_tokens_active"), "tokens"),
		panel(14, "Dropped remote log events", "stat", datasource, metric("remote_log_dropped_events_total"), "events"),
	}
	return grafanaDashboard{
		UID: m.Prefix + "-metrics", Title: m.Prefix + " Metrics", Timezone: "browser", SchemaVersion: 42, Version: 1, Refresh: "30s",
		Time:       map[string]any{"from": "now-1h", "to": "now"},
		Templating: map[string]any{"list": []map[string]any{{"name": "DS_PROMETHEUS", "type": "datasource", "query": "prometheus", "label": "Prometheus", "current": map[string]any{"selected": false, "text": "Prometheus", "value": ""}, "options": []any{}, "refresh": 1, "regex": "", "hide": 0}}},
		Panels:     panels,
	}
}

func panel(id int, title, kind string, datasource map[string]any, expression, legend string) grafanaPanel {
	return grafanaPanel{
		ID: id, Title: title, Type: kind, Datasource: datasource,
		GridPos:     map[string]int{"h": 8, "w": 12, "x": ((id - 1) % 2) * 12, "y": ((id - 1) / 2) * 8},
		Targets:     []grafanaTarget{{Expr: expression, LegendFormat: legend, RefID: "A"}},
		Options:     map[string]any{"legend": map[string]any{"displayMode": "list", "placement": "bottom"}, "tooltip": map[string]any{"mode": "single", "sort": "none"}},
		FieldConfig: map[string]any{"defaults": map[string]any{"color": map[string]any{"mode": "palette-classic"}, "unit": "short"}, "overrides": []any{}},
	}
}
