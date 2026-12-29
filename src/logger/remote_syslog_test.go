package logger

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSyslogAddressDefaultsByTransport(t *testing.T) {
	for _, test := range []struct {
		transport string
		want      string
	}{
		{"udp", "collector.example:514"},
		{"tcp", "collector.example:514"},
		{"tls", "collector.example:6514"},
	} {
		got, err := syslogAddress("collector.example", test.transport)
		if err != nil || got != test.want {
			t.Errorf("syslogAddress(%q) = %q, %v; want %q", test.transport, got, err, test.want)
		}
	}
	if got, err := syslogAddress("[::1]", "udp"); err != nil || got != "[::1]:514" {
		t.Errorf("IPv6 address = %q, %v", got, err)
	}
	if _, err := syslogAddress("collector.example:0", "tcp"); err == nil {
		t.Fatal("port zero was accepted")
	}
	if got,err:=syslogAddress("/run/postelyra/syslog.sock","udp");err!=nil||got!="unixgram:/run/postelyra/syslog.sock"{t.Errorf("Unix datagram address = %q, %v",got,err)}
	if got,err:=syslogAddress("/run/postelyra/syslog.sock","tcp");err!=nil||got!="unix:/run/postelyra/syslog.sock"{t.Errorf("Unix stream address = %q, %v",got,err)}
	if _,err:=syslogAddress("/run/postelyra/syslog.sock","tls");err==nil{t.Fatal("TLS over Unix socket was accepted without a specified peer identity")}
}

func TestFormatRFC5424UsesMappedPRIAndEscapedStructuredData(t *testing.T) {
	timestamp := time.Date(2025, 1, 2, 3, 4, 5, 0, time.UTC)
	message := formatRFC5424("user", "warning", timestamp, "postelyra", "line\nwith data")
	if !strings.HasPrefix(message, "<12>1 2025-01-02T03:04:05Z ") {
		t.Fatalf("RFC 5424 PRI/timestamp = %q", message)
	}
	if !strings.Contains(message, " POSTELYRA [meta@32473 ") {
		t.Fatalf("RFC 5424 message ID does not name Postelyra: %q", message)
	}
	if !strings.Contains(message, ` [meta@32473 level="warning"] line with data`) {
		t.Fatalf("RFC 5424 structured data or message = %q", message)
	}
	message = formatRFC5424("local0", "info", timestamp, "app", "event")
	if !strings.HasPrefix(message, "<134>1 ") {
		t.Fatalf("local0 info priority = %q", message)
	}
}

func TestRemoteSyslogTCPUsesOctetCounting(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := listener.Close(); err != nil {
			t.Errorf("close syslog listener: %v", err)
		}
	})
	address := listener.Addr().String()
	remote, err := newRemoteSyslog(SyslogConfig{Enabled: true, Address: address, Transport: "tcp", AppName: "postelyra", Facility: "user", QueueCapacity: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer remote.close()
	remote.queue <- remoteEvent{time: time.Now(), level: "info", line: "ready"}
	connection, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := connection.Close(); err != nil {
			t.Errorf("close syslog connection: %v", err)
		}
	})
	if err := connection.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("set syslog read deadline: %v", err)
	}
	reader := bufio.NewReader(connection)
	var length int
	if _, err := fmt.Fscan(reader, &length); err != nil {
		t.Fatal(err)
	}
	separator, err := reader.ReadByte()
	if err != nil || separator != ' ' {
		t.Fatalf("octet-counting separator = %q, error %v", separator, err)
	}
	frame := make([]byte, length)
	if _, err := io.ReadFull(reader, frame); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(frame), "<14>1 ") || !strings.HasSuffix(string(frame), " ready") {
		t.Fatalf("octet-counted frame = %q", frame)
	}
}
