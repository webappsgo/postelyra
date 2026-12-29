package server

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"github.com/webappsgo/postelyra/src/common"
	"github.com/webappsgo/postelyra/src/common/i18n"
)

type notificationSocketItem struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	Title     string    `json:"title"`
	Message   string    `json:"message"`
	Link      string    `json:"link,omitempty"`
	Read      bool      `json:"read"`
	CreatedAt time.Time `json:"created_at"`
}

type notificationSocketFrame struct {
	Type         string                  `json:"type"`
	UnreadCount  int                     `json:"unread_count"`
	Notification *notificationSocketItem `json:"notification,omitempty"`
}

type notificationEventHub struct {
	mu          sync.RWMutex
	subscribers map[string]map[chan struct{}]struct{}
	connections map[*websocket.Conn]struct{}
}

func newNotificationEventHub() *notificationEventHub {
	return &notificationEventHub{subscribers: make(map[string]map[chan struct{}]struct{}), connections: make(map[*websocket.Conn]struct{})}
}

func (h *notificationEventHub) register(connection *websocket.Conn) {
	h.mu.Lock()
	h.connections[connection] = struct{}{}
	h.mu.Unlock()
}

func (h *notificationEventHub) unregister(connection *websocket.Conn) {
	h.mu.Lock()
	delete(h.connections, connection)
	h.mu.Unlock()
}

func (h *notificationEventHub) closeConnections() {
	if h == nil {
		return
	}
	h.mu.RLock()
	connections := make([]*websocket.Conn, 0, len(h.connections))
	for connection := range h.connections {
		connections = append(connections, connection)
	}
	h.mu.RUnlock()
	deadline := time.Now().Add(time.Second)
	for _, connection := range connections {
		_ = connection.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down"), deadline)
		_ = connection.Close()
	}
}

func (s *Server) registerNotificationConnection(connection *websocket.Conn) bool {
	s.restartMu.RLock()
	defer s.restartMu.RUnlock()
	if s.shuttingDown {
		return false
	}
	if s.notificationHub != nil {
		s.notificationHub.register(connection)
	}
	return true
}

func (h *notificationEventHub) subscribe(key string) (<-chan struct{}, func()) {
	ch := make(chan struct{}, 1)
	h.mu.Lock()
	if h.subscribers[key] == nil {
		h.subscribers[key] = make(map[chan struct{}]struct{})
	}
	h.subscribers[key][ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subscribers[key], ch)
		if len(h.subscribers[key]) == 0 {
			delete(h.subscribers, key)
		}
		h.mu.Unlock()
	}
}

func (h *notificationEventHub) publish(key string) {
	if h == nil {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	for ch := range h.subscribers[key] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

var notificationSocketUpgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 2048,
	CheckOrigin:     func(r *http.Request) bool { return false },
}

func (s *Server) handleUserNotificationSocket(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.currentUserPrincipal(r)
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	s.serveNotificationSocket(w, r, "user:"+fmt.Sprint(principal.ID), func(ctx context.Context) ([]notificationSocketItem, int, error) {
		items, err := s.listUserNotifications(ctx, principal.ID)
		if err != nil {
			return nil, 0, err
		}
		items = localizeUserNotifications(items, i18n.LangFromRequest(r), time.Now().UTC())
		return userNotificationSocketItems(items)
	})
}

func (s *Server) handleAdminNotificationSocket(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.adminSelfPrincipal(w, r)
	if !ok {
		return
	}
	s.serveNotificationSocket(w, r, "admin:"+fmt.Sprint(principal.ID), func(ctx context.Context) ([]notificationSocketItem, int, error) {
		items, err := s.listAdminNotifications(ctx, principal.ID)
		if err != nil {
			return nil, 0, err
		}
		return adminNotificationSocketItems(items)
	})
}

func userNotificationSocketItems(items []userNotificationRecord) ([]notificationSocketItem, int, error) {
	result := make([]notificationSocketItem, 0, len(items))
	unread := 0
	for _, item := range items {
		result = append(result, notificationSocketItem{ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message, Link: item.Link, Read: item.Read, CreatedAt: item.CreatedAt})
		if !item.Read {
			unread++
		}
	}
	return result, unread, nil
}

func adminNotificationSocketItems(items []adminNotificationRecord) ([]notificationSocketItem, int, error) {
	result := make([]notificationSocketItem, 0, len(items))
	unread := 0
	for _, item := range items {
		result = append(result, notificationSocketItem{ID: item.ID, Type: item.Type, Title: item.Title, Message: item.Message, Link: item.Link, Read: item.Read, CreatedAt: item.CreatedAt})
		if !item.Read {
			unread++
		}
	}
	return result, unread, nil
}

func (s *Server) serveNotificationSocket(w http.ResponseWriter, r *http.Request, key string, load func(context.Context) ([]notificationSocketItem, int, error)) {
	if !s.validNotificationSocketOrigin(r) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	upgrader := notificationSocketUpgrader
	upgrader.CheckOrigin = func(request *http.Request) bool { return s.validNotificationSocketOrigin(request) }
	connection, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer common.CloseOnReturn(connection, "close regular-user notification websocket")
	if !s.registerNotificationConnection(connection) {
		_ = connection.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseGoingAway, "server shutting down"), time.Now().Add(time.Second))
		return
	}
	if s.notificationHub != nil {
		defer s.notificationHub.unregister(connection)
	}
	var events <-chan struct{}
	var unsubscribe func()
	if s.notificationHub != nil {
		events, unsubscribe = s.notificationHub.subscribe(key)
		defer unsubscribe()
	}
	connection.SetReadLimit(1024)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			if _, _, err := connection.ReadMessage(); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	items, unread, err := load(ctx)
	cancel()
	if err != nil {
		_ = connection.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseTryAgainLater, ""), time.Now().Add(time.Second))
		return
	}
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		seen[item.ID] = struct{}{}
	}
	if err := connection.WriteJSON(notificationSocketFrame{Type: "snapshot", UnreadCount: unread}); err != nil {
		return
	}
	lastUnread := unread
	for {
		select {
		case <-r.Context().Done():
			return
		case <-readDone:
			return
		case <-events:
			ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
			items, unread, err := load(ctx)
			cancel()
			if err != nil {
				return
			}
			if unread != lastUnread {
				if err := connection.WriteJSON(notificationSocketFrame{Type: "badge", UnreadCount: unread}); err != nil {
					return
				}
				lastUnread = unread
			}
			for _, item := range items {
				if _, ok := seen[item.ID]; ok {
					continue
				}
				seen[item.ID] = struct{}{}
				copy := item
				if err := connection.WriteJSON(notificationSocketFrame{Type: "notification", UnreadCount: unread, Notification: &copy}); err != nil {
					return
				}
			}
			if len(seen) > 200 {
				seen = make(map[string]struct{}, len(items))
				for _, item := range items {
					seen[item.ID] = struct{}{}
				}
			}
		}
	}
}

func (s *Server) validNotificationSocketOrigin(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	return origin != "" && s.isOwnOrigin(origin)
}
