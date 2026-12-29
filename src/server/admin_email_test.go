package server

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/config"
)

func TestDetectedSMTPIsRuntimeOnly(t *testing.T) {
	cfg := &config.Config{}
	s := &Server{cfg: cfg}
	s.setDetectedSMTP("127.0.0.1", 2525)
	s.setEmailTransportAvailable(true)
	settings := s.runtimeEmailSettings(cfg.Server.Notifications.Email)
	if settings.SMTP.Host != "127.0.0.1" || settings.SMTP.Port != 2525 {
		t.Fatalf("runtime SMTP settings = %s:%d", settings.SMTP.Host, settings.SMTP.Port)
	}
	if cfg.Server.Notifications.Email.SMTP.Host != "" || cfg.Server.Notifications.Email.SMTP.Port != 0 {
		t.Fatalf("detected SMTP was persisted to application config: %+v", cfg.Server.Notifications.Email.SMTP)
	}
	if !s.emailTransportAvailable() {
		t.Fatal("detected SMTP transport was not marked available")
	}
}

func TestAdminEmailAPIStoresSMTPPasswordAsSecret(t *testing.T) {
	directory := t.TempDir()
	configPath := filepath.Join(directory, "server.yml")
	if err := os.WriteFile(configPath, []byte("server: {}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	previousPath := config.GetConfigPath()
	config.SetConfigPath(configPath)
	t.Cleanup(func() { config.SetConfigPath(previousPath) })
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	cfg.Server.Notifications.Email.SMTP.Port = 587
	cfg.Server.Notifications.Email.SMTP.TLS = "auto"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	page := httptest.NewRequest(http.MethodGet, "/server/administration/email", nil)
	page.Header.Set("X-Test-Identity", "admin")
	page.Header.Set("Accept", "text/html")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, page)
	if response.Code != http.StatusOK || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Send test email") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Email: SSL expiring") || !strings.Contains(compactJSONBody(response.Body.Bytes()), "Email: backup failed") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `action="/server/administration/email/test"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `name="to"`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), "SMTP is unavailable. Email features are disabled.") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `href="/server/administration/email"`) {
		t.Fatalf("GET email page = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}

	patch := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/email", strings.NewReader(`{"smtp":{"host":"smtp.example.net","port":587,"username":"mailer","password":"secret-test-value","tls":"starttls"},"from":{"name":"Mail Admin","email":"no-reply@example.net"},"events":{"scheduler_error":false,"ssl_expiring":false}}`))
	patch.Header.Set("Authorization", "Bearer adm_test-token")
	patch.Header.Set("Content-Type", "application/json")
	patch.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, patch)
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "secret-test-value") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"password_configured":true`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"scheduler_error":false`) || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"ssl_expiring":false`) {
		t.Fatalf("PATCH email settings = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	area, err := os.ReadFile(filepath.Join(directory, "server.d", "notifications.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(area), "secret-test-value") || !strings.Contains(string(area), "scheduler_error: false") || !strings.Contains(string(area), "ssl_expiring: false") {
		t.Fatalf("SMTP password was written to notifications.yml: %s", area)
	}
	secrets, err := os.ReadFile(filepath.Join(directory, "secrets.yml"))
	if err != nil || !strings.Contains(string(secrets), "secret-test-value") {
		t.Fatalf("SMTP password was not written to secrets.yml: %s, error %v", secrets, err)
	}
	info, err := os.Stat(filepath.Join(directory, "secrets.yml"))
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("secrets.yml mode = %v, error = %v", info.Mode().Perm(), err)
	}

	get := httptest.NewRequest(http.MethodGet, "/api/v1/server/administration/email", nil)
	get.Header.Set("Authorization", "Bearer adm_test-token")
	get.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, get)
	if response.Code != http.StatusOK || strings.Contains(compactJSONBody(response.Body.Bytes()), "secret-test-value") || !strings.Contains(compactJSONBody(response.Body.Bytes()), `"host":"smtp.example.net"`) {
		t.Fatalf("GET email settings = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
	invalid := httptest.NewRequest(http.MethodPatch, "/api/v1/server/administration/email", strings.NewReader(`{"events":{"not_an_email_event":true}}`))
	invalid.Header.Set("Authorization", "Bearer adm_test-token")
	invalid.Header.Set("Content-Type", "application/json")
	invalid.Header.Set("Accept", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, invalid)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("PATCH unknown email event = %d %s", response.Code, compactJSONBody(response.Body.Bytes()))
	}
}

func TestAdminEmailTestEndpointEnforcesServerAdminAndConfiguration(t *testing.T) {
	cfg := &config.Config{}
	cfg.Server.AdminPath = "administration"
	s := NewWithAuthenticator(cfg, nil, panelTestAuth{})
	path := "/api/v1/server/administration/email/test"
	request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"to":"recipient@example.test"}`))
	request.Header.Set("Authorization", "Bearer usr_rw-token")
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("regular user test email request = %d, want 403", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest {
		t.Fatalf("malformed test email body = %d, want 400", response.Code)
	}
	request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{"to":"recipient@example.test"}`))
	request.Header.Set("Authorization", "Bearer adm_test-token")
	request.Header.Set("Content-Type", "application/json")
	response = httptest.NewRecorder()
	s.router.ServeHTTP(response, request)
	if response.Code != http.StatusBadGateway {
		t.Fatalf("unconfigured SMTP test email = %d, want 502", response.Code)
	}
}

func TestSMTPAuthenticationIsNotAttemptedBeforeTLS(t *testing.T) {
	useEmailTemplateConfig(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan string, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = fmt.Fprint(connection, "220 smtp.test ESMTP\r\n")
		reader := bufio.NewReader(connection)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			commands <- strings.TrimSpace(line)
			if strings.HasPrefix(strings.ToUpper(line), "EHLO ") {
				_, _ = fmt.Fprint(connection, "250-smtp.test\r\n250 SIZE 100000\r\n")
			} else if strings.EqualFold(strings.TrimSpace(line), "QUIT") {
				_, _ = fmt.Fprint(connection, "221 goodbye\r\n")
				return
			}
		}
	}()
	port, err := strconv.Atoi(strings.Split(listener.Addr().String(), ":")[1])
	if err != nil {
		t.Fatal(err)
	}
	settings := config.NotificationEmailConfig{SMTP: config.NotificationSMTPConfig{Host: "127.0.0.1", Port: port, Username: "user", Password: "secret", TLS: "auto"}, From: config.NotificationFromConfig{Email: "sender@example.net"}}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	server := testServer()
	server.setEmailTransportAvailable(true)
	err = server.sendAdminTestEmail(ctx, settings, "recipient@example.net", "example.net")
	cancel()
	if err == nil || !strings.Contains(err.Error(), "requires an encrypted connection") {
		t.Fatalf("sendAdminTestEmail error = %v, want encrypted-connection failure", err)
	}
	_ = listener.Close()
	<-done
	close(commands)
	for command := range commands {
		if strings.HasPrefix(strings.ToUpper(command), "AUTH ") {
			t.Fatalf("SMTP authentication was attempted in cleartext: %q", command)
		}
	}
}

func TestSMTPProbeRequiresAnEHLOGreeting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	commands := make(chan string, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}
		defer func() { _ = connection.Close() }()
		_, _ = fmt.Fprint(connection, "220 smtp.test ESMTP\r\n")
		reader := bufio.NewReader(connection)
		for {
			line, readErr := reader.ReadString('\n')
			if readErr != nil {
				return
			}
			command := strings.TrimSpace(line)
			commands <- command
			if strings.HasPrefix(strings.ToUpper(command), "EHLO ") {
				_, _ = fmt.Fprint(connection, "250-smtp.test\r\n250 SIZE 100000\r\n")
			} else if strings.EqualFold(command, "QUIT") {
				_, _ = fmt.Fprint(connection, "221 goodbye\r\n")
				return
			}
		}
	}()
	port, err := strconv.Atoi(strings.Split(listener.Addr().String(), ":")[1])
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	err = probeSMTP(ctx, config.NotificationEmailConfig{SMTP: config.NotificationSMTPConfig{Host: "127.0.0.1", Port: port, TLS: "auto"}})
	cancel()
	if err != nil {
		t.Fatalf("probeSMTP error = %v", err)
	}
	_ = listener.Close()
	<-done
	if command := <-commands; !strings.HasPrefix(strings.ToUpper(command), "EHLO ") {
		t.Fatalf("first SMTP command = %q, want EHLO", command)
	}
}
