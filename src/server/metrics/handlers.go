package metrics

import (
	"encoding/json"
	"net/http"
	"time"
)

// LokiDeliveryStatus is the only data exposed by the Loki status endpoint.
type LokiDeliveryStatus struct {
	Enabled         bool    `json:"enabled"`
	State           string  `json:"state"`
	QueueDepth      int     `json:"queue_depth"`
	LastSuccessAt   *string `json:"last_success_at"`
	LastFailureCode *string `json:"last_failure_code"`
}

// LokiHandler returns the local delivery snapshot without probing the sink.
func LokiHandler(snapshot func() LokiDeliveryStatus) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		status := LokiDeliveryStatus{State: "disabled"}
		if snapshot != nil {
			status = snapshot()
		}
		if !status.Enabled {
			status.State = "disabled"
		} else if status.State != "idle" && status.State != "sending" && status.State != "error" {
			status.State = "error"
		}
		if status.QueueDepth < 0 {
			status.QueueDepth = 0
		}
		if status.LastSuccessAt != nil {
			parsed, err := time.Parse(time.RFC3339, *status.LastSuccessAt)
			if err != nil {
				status.LastSuccessAt = nil
			} else {
				value := parsed.UTC().Format(time.RFC3339)
				status.LastSuccessAt = &value
			}
		}
		if status.LastFailureCode != nil && !validLokiFailureCode(*status.LastFailureCode) {
			value := "other"
			status.LastFailureCode = &value
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(status)
	})
}

func validLokiFailureCode(value string) bool {
	switch value {
	case "connection", "timeout", "unauthorized", "rate_limited", "queue_full", "invalid_response", "other":
		return true
	default:
		return false
	}
}

// ServiceHandler creates one authenticated monitoring handler from persisted configuration.
func (m *Metrics) ServiceHandler(service string, lokiSnapshot func() LokiDeliveryStatus) http.Handler {
	if !m.settings.Enabled {
		return http.NotFoundHandler()
	}
	var handler http.Handler
	switch service {
	case "", "prometheus":
		handler = m.Handler()
	case "grafana":
		handler = m.GrafanaHandler()
	case "loki":
		handler = LokiHandler(lokiSnapshot)
	default:
		handler = http.NotFoundHandler()
	}
	return MetricsAuth(service, m.settings.Auth.Tokens[service], m.settings.Auth.AllowUnauthenticated, handler)
}
