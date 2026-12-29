package logger

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common"
)

// SyslogConfig defines an asynchronous RFC 5424 remote syslog sink.
type SyslogConfig struct {
	Enabled        bool
	Address        string
	Transport      string
	AppName        string
	Facility       string
	VerifyPeer     bool
	CAFile         string
	ClientCertFile string
	ClientKeyFile  string
	SSLDirectory   string
	QueueCapacity  int
	IncludeDebug   bool
}

type remoteSyslog struct {
	config SyslogConfig
	queue  chan remoteEvent
	stop   chan struct{}
	done   chan struct{}
	client *tls.Config
}

// ConfigureSyslog enables or disables the remote syslog transport.
func ConfigureSyslog(cfg SyslogConfig) error {
	if global == nil {
		return errors.New("logger is not initialized")
	}
	var next *remoteSyslog
	if cfg.Enabled {
		created, err := newRemoteSyslog(cfg)
		if err != nil {
			return err
		}
		next = created
	}
	global.mu.Lock()
	previous := global.remoteSyslog
	global.remoteSyslog = next
	global.syslogSettings = cfg
	global.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	return nil
}

func newRemoteSyslog(cfg SyslogConfig) (*remoteSyslog, error) {
	if cfg.QueueCapacity < 1 {
		cfg.QueueCapacity = 10000
	}
	if cfg.Transport != "udp" && cfg.Transport != "tcp" && cfg.Transport != "tls" {
		return nil, errors.New("syslog transport must be udp, tcp, or tls")
	}
	address, err := syslogAddress(cfg.Address, cfg.Transport)
	if err != nil {
		return nil, err
	}
	cfg.Address = address
	if cfg.AppName == "" {
		cfg.AppName = "postelyra"
	}
	if _, ok := syslogFacilities[cfg.Facility]; !ok {
		return nil, errors.New("unsupported syslog facility")
	}
	remote := &remoteSyslog{config: cfg, queue: make(chan remoteEvent, cfg.QueueCapacity), stop: make(chan struct{}), done: make(chan struct{})}
	if cfg.Transport == "tls" {
		remote.client, err = syslogTLSConfig(cfg)
		if err != nil {
			return nil, err
		}
	}
	go remote.run()
	return remote, nil
}

func syslogAddress(address, transport string) (string, error) {
	address = strings.TrimSpace(address)
	if filepath.IsAbs(address) {
		if strings.ContainsAny(address," \t\r\n\x00") || filepath.Clean(address)!=address { return "",errors.New("syslog Unix socket path is invalid") }
		switch transport {case "udp":return "unixgram:"+address,nil;case "tcp":return "unix:"+address,nil;default:return "",errors.New("TLS syslog cannot use a Unix socket without a defined peer identity")}
	}
	if address == "" || strings.ContainsAny(address, " \t\r\n/\\\x00") {
		return "", errors.New("syslog address must be a host or host:port")
	}
	if host, port, err := net.SplitHostPort(address); err == nil {
		if host == "" {
			return "", errors.New("syslog address host is empty")
		}
		if port == "" {
			return "", errors.New("syslog address port is empty")
		}
		if value, err := strconv.Atoi(port); err != nil || value < 1 || value > 65535 {
			return "", errors.New("syslog address port must be between 1 and 65535")
		}
		return net.JoinHostPort(host, port), nil
	}
	if strings.HasPrefix(address, "[") && strings.HasSuffix(address, "]") {
		address = strings.TrimSuffix(strings.TrimPrefix(address, "["), "]")
	}
	if strings.Contains(address, ":") && net.ParseIP(address) == nil {
		return "", errors.New("syslog address must be a host or host:port")
	}
	port := "514"
	if transport == "tls" {
		port = "6514"
	}
	return net.JoinHostPort(address, port), nil
}

func syslogTLSConfig(cfg SyslogConfig) (*tls.Config, error) {
	settings := &tls.Config{MinVersion: tls.VersionTLS12}
	if !cfg.VerifyPeer {
		settings.InsecureSkipVerify = true
	}
	if cfg.CAFile != "" {
		ca, err := readSyslogTLSFile(cfg.SSLDirectory, cfg.CAFile)
		if err != nil {
			return nil, fmt.Errorf("read syslog CA file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(ca) {
			return nil, errors.New("syslog CA file contains no certificates")
		}
		settings.RootCAs = pool
	}
	if cfg.ClientCertFile != "" || cfg.ClientKeyFile != "" {
		if cfg.ClientCertFile == "" || cfg.ClientKeyFile == "" {
			return nil, errors.New("syslog client certificate and key must be configured together")
		}
		certPEM, err := readSyslogTLSFile(cfg.SSLDirectory, cfg.ClientCertFile)
		if err != nil {
			return nil, fmt.Errorf("read syslog client certificate: %w", err)
		}
		keyPath, err := syslogTLSPath(cfg.SSLDirectory, cfg.ClientKeyFile)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(keyPath, 0600); err != nil {
			return nil, fmt.Errorf("secure syslog client key: %w", err)
		}
		keyPEM, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		certificate, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, fmt.Errorf("load syslog client identity: %w", err)
		}
		settings.Certificates = []tls.Certificate{certificate}
	}
	return settings, nil
}

func syslogTLSPath(directory, name string) (string, error) {
	if directory == "" || name == "" || filepath.IsAbs(name) {
		return "", errors.New("syslog TLS files must be named inside config_dir/ssl")
	}
	directoryInfo, err := os.Lstat(directory)
	if err != nil || !directoryInfo.IsDir() || directoryInfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("syslog TLS directory must be a real config_dir/ssl directory")
	}
	root, err := filepath.EvalSymlinks(directory)
	if err != nil {
		return "", err
	}
	path := filepath.Join(root, filepath.Clean(name))
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	relative, err := filepath.Rel(root, resolved)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return "", errors.New("syslog TLS file must resolve inside config_dir/ssl")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("syslog TLS file must be a regular file")
	}
	return resolved, nil
}

func readSyslogTLSFile(directory, name string) ([]byte, error) {
	path, err := syslogTLSPath(directory, name)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(path)
}

func (r *remoteSyslog) enqueue(event remoteEvent) bool {
	if event.level == "debug" && !r.config.IncludeDebug {
		return false
	}
	select {
	case r.queue <- event:
		return false
	default:
		remoteDropped.Add(1)
		if observer := remoteDropObserver.Load(); observer != nil && *observer != nil {
			(*observer)()
		}
		return true
	}
}

func (r *remoteSyslog) run() {
	defer close(r.done)
	for {
		select {
		case <-r.stop:
			return
		case event := <-r.queue:
			r.deliver(event)
		}
	}
}

func (r *remoteSyslog) deliver(event remoteEvent) {
	wait := 250 * time.Millisecond
	for attempt := 0; ; attempt++ {
		err := r.send(event)
		if err == nil || r.config.Transport == "udp" || attempt >= 5 {
			return
		}
		select {
		case <-r.stop:
			return
		case <-time.After(wait):
		}
		if wait < 8*time.Second {
			wait *= 2
		}
	}
}

func (r *remoteSyslog) send(event remoteEvent) error {
	message := formatRFC5424(r.config.Facility, event.level, event.time, r.config.AppName, event.line)
	network := "udp"
	address:=r.config.Address
	if strings.HasPrefix(address,"unixgram:"){network="unixgram";address=strings.TrimPrefix(address,"unixgram:")}
	if strings.HasPrefix(address,"unix:"){network="unix";address=strings.TrimPrefix(address,"unix:")}
	if (r.config.Transport == "tcp" || r.config.Transport == "tls") && network=="udp" {
		network = "tcp"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	connection, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		return err
	}
	defer common.CloseOnReturn(connection, "close remote syslog connection")
	if err := connection.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	if r.config.Transport == "tls" {
		settings := r.client.Clone()
		host, _, splitErr := net.SplitHostPort(r.config.Address)
		if splitErr != nil {
			return splitErr
		}
		settings.ServerName = strings.Trim(host, "[]")
		tlsConnection := tls.Client(connection, settings)
		if err := tlsConnection.HandshakeContext(ctx); err != nil {
			return err
		}
		connection = tlsConnection
	}
	if r.config.Transport == "tcp" || r.config.Transport == "tls" {
		message = strconv.Itoa(len(message)) + " " + message
	}
	data := []byte(message)
	for len(data) > 0 {
		written, err := connection.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrShortWrite
		}
		data = data[written:]
	}
	return nil
}

var syslogFacilities = map[string]int{"kern": 0, "user": 1, "mail": 2, "daemon": 3, "auth": 4, "syslog": 5, "lpr": 6, "news": 7, "uucp": 8, "cron": 9, "authpriv": 10, "ftp": 11, "local0": 16, "local1": 17, "local2": 18, "local3": 19, "local4": 20, "local5": 21, "local6": 22, "local7": 23}

func formatRFC5424(facility string, level string, timestamp time.Time, appName, message string) string {
	severity := map[string]int{"emergency": 0, "alert": 1, "critical": 2, "error": 3, "warn": 4, "warning": 4, "notice": 5, "info": 6, "audit": 6, "access": 6, "security": 4, "debug": 7}[strings.ToLower(level)]
	priority := syslogFacilities[facility]*8 + severity
	hostname, err := os.Hostname()
	if err != nil || hostname == "" {
		hostname = "-"
	}
	hostname = syslogHeaderValue(hostname, 255)
	appName = syslogHeaderValue(appName, 48)
	if appName == "" {
		appName = "-"
	}
	structured := strings.NewReplacer("\\", "\\\\", `"`, `\"`, "]", `\]`).Replace(strings.ToLower(level))
	message = sanitize(message)
	return fmt.Sprintf("<%d>1 %s %s %s %d POSTELYRA [meta@32473 level=\"%s\"] %s", priority, timestamp.UTC().Format(time.RFC3339Nano), hostname, appName, os.Getpid(), structured, message)
}

func syslogHeaderValue(value string, limit int) string {
	value = strings.Map(func(character rune) rune {
		if character < 33 || character > 126 || strings.ContainsRune(`"[]`, character) {
			return -1
		}
		return character
	}, value)
	if len(value) > limit {
		value = value[:limit]
	}
	return value
}

func (r *remoteSyslog) close() {
	close(r.stop)
	<-r.done
}
