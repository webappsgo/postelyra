package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/webappsgo/postelyra/src/common"
)

func TestUserNotificationSocketDeliversNewNotifications(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO users (id,username,email,password,enabled,verified) VALUES (7,'panel-user','user@invalid.test','unused',1,1)`); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.router)
	defer server.Close()
	s.cfg.Server.PublicOrigin = server.URL
	address := "ws" + strings.TrimPrefix(server.URL, "http") + "/users/notifications/ws"
	header := http.Header{"Origin": []string{server.URL}, "X-Test-Identity": []string{"user"}}
	connection, _, err := websocket.DefaultDialer.Dial(address, header)
	if err != nil {
		t.Fatalf("connect notification socket: %v", err)
	}
	defer common.CloseOnReturn(connection, "close notification websocket test connection")
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	var snapshot notificationSocketFrame
	if err := connection.ReadJSON(&snapshot); err != nil || snapshot.Type != "snapshot" || snapshot.UnreadCount != 0 {
		t.Fatalf("initial snapshot = %#v, err=%v", snapshot, err)
	}
	if err := s.createUserNotification(t.Context(), 7, "profile_updated", "success", "Profile updated", "Your profile was updated.", "/users/settings"); err != nil {
		t.Fatalf("create notification: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	var update notificationSocketFrame
	if err := connection.ReadJSON(&update); err != nil {
		t.Fatalf("read live notification: %v", err)
	}
	if update.Type != "badge" || update.UnreadCount != 1 {
		t.Fatalf("badge update = %#v", update)
	}
	if err := connection.ReadJSON(&update); err != nil || update.Type != "notification" || update.Notification == nil || update.Notification.Title != "Profile updated" {
		t.Fatalf("notification update = %#v, err=%v", update, err)
	}
}

func TestNotificationSocketRejectsCrossOrigin(t *testing.T) {
	s, _ := newRecoveryTestServer(t)
	server := httptest.NewServer(s.router)
	defer server.Close()
	address := "ws" + strings.TrimPrefix(server.URL, "http") + "/users/notifications/ws"
	header := http.Header{"Origin": []string{"https://attacker.invalid"}, "X-Test-Identity": []string{"user"}}
	connection, response, err := websocket.DefaultDialer.Dial(address, header)
	if connection != nil {
		_ = connection.Close()
	}
	if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin upgrade response = %#v, err=%v", response, err)
	}
}

func TestAdminNotificationSocketDeliversNewNotifications(t *testing.T) {
	s, db := newRecoveryTestServer(t)
	if _, err := testUsersStore(t, db).Exec(`INSERT INTO admins (id,username,password,email,role,is_primary,enabled) VALUES (7,'panel-user','unused','admin@invalid.test','admin',1,1)`); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.router)
	defer server.Close()
	s.cfg.Server.PublicOrigin = server.URL
	address := "ws" + strings.TrimPrefix(server.URL, "http") + "/server/administration/panel-user/notifications/ws"
	header := http.Header{"Origin": []string{server.URL}, "X-Test-Identity": []string{"admin"}}
	connection, _, err := websocket.DefaultDialer.Dial(address, header)
	if err != nil {
		t.Fatalf("connect admin notification socket: %v", err)
	}
	defer common.CloseOnReturn(connection, "close admin notification websocket test connection")
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	var snapshot notificationSocketFrame
	if err := connection.ReadJSON(&snapshot); err != nil || snapshot.Type != "snapshot" || snapshot.UnreadCount != 0 {
		t.Fatalf("initial admin snapshot = %#v, err=%v", snapshot, err)
	}
	if err := s.createAdminNotification(t.Context(), 7, "login_alert", "security", "New sign-in", "A new sign-in was detected.", "/server/administration/security"); err != nil {
		t.Fatalf("create admin notification: %v", err)
	}
	_ = connection.SetReadDeadline(time.Now().Add(5 * time.Second))
	var update notificationSocketFrame
	if err := connection.ReadJSON(&update); err != nil || update.Type != "badge" || update.UnreadCount != 1 {
		t.Fatalf("admin badge update = %#v, err=%v", update, err)
	}
	if err := connection.ReadJSON(&update); err != nil || update.Type != "notification" || update.Notification == nil || update.Notification.Title != "New sign-in" {
		t.Fatalf("admin notification update = %#v, err=%v", update, err)
	}
}

func TestNotificationEventHubScopesAndCoalescesSignals(t *testing.T) {
	hub := newNotificationEventHub()
	userEvents, unsubscribeUser := hub.subscribe("user:7")
	defer unsubscribeUser()
	adminEvents, unsubscribeAdmin := hub.subscribe("admin:7")
	defer unsubscribeAdmin()

	hub.publish("user:7")
	hub.publish("user:7")
	select {
	case <-userEvents:
	default:
		t.Fatal("subscriber did not receive a user event")
	}
	select {
	case <-userEvents:
		t.Fatal("duplicate user events were not coalesced")
	default:
	}
	select {
	case <-adminEvents:
		t.Fatal("user event reached an admin subscriber")
	default:
	}
	hub.publish("admin:7")
	select {
	case <-adminEvents:
	default:
		t.Fatal("subscriber did not receive an admin event")
	}
}

func TestNotificationEventHubClosesConnectionsWithGoingAway(t *testing.T) {
	hub := newNotificationEventHub()
	registered := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := notificationSocketUpgrader
		upgrader.CheckOrigin = func(*http.Request) bool { return true }
		connection, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		hub.register(connection)
		close(registered)
		defer hub.unregister(connection)
		defer common.CloseOnReturn(connection, "close notification event hub test connection")
		_, _, _ = connection.ReadMessage()
	}))
	defer server.Close()
	address := "ws" + strings.TrimPrefix(server.URL, "http")
	connection, _, err := websocket.DefaultDialer.Dial(address, nil)
	if err != nil {
		t.Fatalf("connect notification socket: %v", err)
	}
	defer common.CloseOnReturn(connection, "close notification event hub client connection")
	<-registered

	hub.closeConnections()
	_, _, err = connection.ReadMessage()
	closeError, ok := err.(*websocket.CloseError)
	if !ok || closeError.Code != websocket.CloseGoingAway {
		t.Fatalf("shutdown close = %v, want code %d", err, websocket.CloseGoingAway)
	}
}
