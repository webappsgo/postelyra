package server

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestAdminSchedulerAPIListsUpdatesAndRunsTasks(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.Database.Driver = "sqlite"
	cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
	cfg.Server.AdminPath = "administration"
	db, err := database.Connect(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.EnsureSchema(); err != nil {
		t.Fatal(err)
	}
	scheduled, err := scheduler.New(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(scheduled.Stop)
	runFinished := make(chan struct{})
	scheduled.RegisterTask("manual", "Manual API task", "@every 1h", func(context.Context) error {
		close(runFinished)
		return nil
	}, true)
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.SetScheduler(scheduled)

	response := sendProfileAPIRequest(s, "GET", "/api/v1/server/administration/scheduler", "")
	if response.Code != 200 || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Manual API task") {
		t.Fatalf("GET scheduler list = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "GET", "/api/v1/server/administration/scheduler/manual", "")
	if response.Code != 200 || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"id":"manual"`) {
		t.Fatalf("GET scheduler task = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "PATCH", "/api/v1/server/administration/scheduler/manual", `{"schedule":"0 4 * * *","enabled":false}`)
	if response.Code != 200 || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"schedule":"0 4 * * *"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"enabled":false`) {
		t.Fatalf("PATCH scheduler task = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "PATCH", "/api/v1/server/administration/scheduler/manual", `{"schedule":"invalid schedule"}`)
	if response.Code != 400 {
		t.Fatalf("PATCH invalid scheduler schedule = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "POST", "/api/v1/server/administration/scheduler/manual/enable", "")
	if response.Code != 200 || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"enabled":true`) {
		t.Fatalf("POST scheduler enable = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "POST", "/api/v1/server/administration/scheduler/manual/disable", "")
	if response.Code != 200 || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"enabled":false`) {
		t.Fatalf("POST scheduler disable = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	response = sendProfileAPIRequest(s, "POST", "/api/v1/server/administration/scheduler/manual/run", "")
	if response.Code != 202 || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"id":"manual"`) {
		t.Fatalf("POST scheduler run = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	select {
	case <-runFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("API-triggered task did not run")
	}
}
