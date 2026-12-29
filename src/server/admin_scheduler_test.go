package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
	"github.com/webappsgo/postelyra/src/database"
	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestAdminSchedulerPageListsAndTriggersTask(t *testing.T) {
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
	scheduled.RegisterTask("manual", "Manual test task", "@every 1h", func(context.Context) error {
		close(runFinished)
		return nil
	}, false)
	s := NewWithAuthenticator(cfg, db, panelTestAuth{})
	s.SetScheduler(scheduled)

	get := httptest.NewRequest(http.MethodGet, "/server/administration/scheduler", nil)
	get.Header.Set("X-Test-Identity", "admin")
	get.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), "Manual test task") || !strings.Contains(response.Body.String(), "Run now") || !strings.Contains(response.Body.String(), "/scheduler/manual/run") || !strings.Contains(response.Body.String(), "/scheduler/manual/enable") {
		t.Fatalf("GET scheduler page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	update := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/manual", strings.NewReader("csrf_token=csrf&schedule=0+5+%2A+%2A+%2A"))
	update.Header.Set("X-Test-Identity", "admin")
	update.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	update.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, update)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/scheduler?saved=1" {
		t.Fatalf("POST scheduler update = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	status, err := scheduled.TaskStatus("manual")
	if err != nil || status.Schedule != "0 5 * * *" || status.Enabled {
		t.Fatalf("updated schedule task = %#v, error %v", status, err)
	}

	for _, operation := range []string{"enable", "disable"} {
		request := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/manual/"+operation, strings.NewReader("csrf_token=csrf"))
		request.Header.Set("X-Test-Identity", "admin")
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.Header.Set("Accept", "text/html")
		result := httptest.NewRecorder()
		s.router.ServeHTTP(result, request)
		if result.Code != http.StatusSeeOther || result.Header().Get("Location") != "/server/administration/scheduler?saved=1" {
			t.Fatalf("POST scheduler %s = %d location=%q", operation, result.Code, result.Header().Get("Location"))
		}
		status, err = scheduled.TaskStatus("manual")
		if err != nil || status.Enabled != (operation == "enable") {
			t.Fatalf("scheduler task after %s = %#v, error %v", operation, status, err)
		}
	}

	post := httptest.NewRequest(http.MethodPost, "/server/administration/scheduler/manual/run", strings.NewReader("csrf_token=csrf"))
	post.Header.Set("X-Test-Identity", "admin")
	post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post.Header.Set("Accept", "text/html")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, post)
	if response.Code != http.StatusSeeOther || response.Header().Get("Location") != "/server/administration/scheduler?triggered=1" {
		t.Fatalf("POST scheduler run = %d location=%q body=%s", response.Code, response.Header().Get("Location"), compactJSONBody(response.Body.Bytes()))
	}
	select {
	case <-runFinished:
	case <-time.After(5 * time.Second):
		t.Fatal("task was not executed")
	}
}

func TestServerRegistersModeBoundSchedulerTasksOnlyWhenActive(t *testing.T) {
	for _, test := range []struct {
		name      string
		clusterID string
		clustered bool
	}{
		{name: "standalone"},
		{name: "clustered", clusterID: "cluster-test", clustered: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := &config.Config{}
			cfg.Server.Database.Driver = "sqlite"
			cfg.Server.Database.Name = filepath.Join(t.TempDir(), "server.db")
			cfg.Server.AdminPath = "administration"
			cfg.Server.Cluster.ClusterID = test.clusterID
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
			NewWithAuthenticator(cfg, db, panelTestAuth{}).SetScheduler(scheduled)
			_, clusterErr := scheduled.TaskStatus("cluster_heartbeat")
			if (clusterErr == nil) != test.clustered {
				t.Fatalf("cluster heartbeat registered=%t, want %t (error %v)", clusterErr == nil, test.clustered, clusterErr)
			}
			if _, err := scheduled.TaskStatus("tor_health"); err == nil {
				t.Fatal("Tor health task registered without an app-owned Tor provider")
			}
			for _, taskID := range []string{"mail_queue_sample", "mail_service_health_sample", "mail_queue_sample_cleanup"} {
				if _, err := scheduled.TaskStatus(taskID); err != nil {
					t.Errorf("mail metrics task %q was not registered: %v", taskID, err)
				}
			}
		})
	}
}
