package logger

import (
	"strings"
	"testing"
	"time"
)

func TestAccessFormatsAlwaysCarryRequestID(t *testing.T) {
	e := AccessEvent{Time: time.Date(2024,10,10,13,55,36,0,time.UTC), RemoteIP:"192.0.2.1", Method:"GET", Path:"/healthz", Protocol:"HTTP/1.1", Status:200, RequestID:"req-fixed"}
	for _, format := range []string{"apache","nginx","json","custom"} { line,err:=RenderAccess(format,"{method} {path}",e); if err!=nil {t.Fatal(err)}; if !strings.Contains(line,"req-fixed") {t.Errorf("%s omitted request ID: %s",format,line)} }
}

func TestSecurityFormatRenderers(t *testing.T) {
	e:=SecurityEvent{Time:time.Date(2024,10,10,13,55,36,0,time.UTC),RemoteIP:"192.0.2.1",Message:"Failed login",Event:"auth.failure",RequestID:"req-fixed"}
	for _,format:=range []string{"fail2ban","syslog","cef","json","text"}{line,err:=RenderSecurity(format,e);if err!=nil||line==""{t.Errorf("%s: %q %v",format,line,err)}}
}

func TestCustomAccessFormatSupportsTLSAndGeoIPVariables(t *testing.T) {
	e:=AccessEvent{Time:time.Date(2024,10,10,13,55,36,0,time.UTC),RemoteIP:"192.0.2.1",RequestID:"req-fixed",TLSVersion:"TLS 1.3",Country:"US",ASN:"64500"}
	line,err:=RenderAccess("custom","{tls_version} {country} {asn} {request_id}",e)
	if err!=nil||line!="TLS 1.3 US 64500 req-fixed"{t.Fatalf("custom variables = %q, %v",line,err)}
}

func TestEmptyCustomAccessUsesApacheFallback(t *testing.T) {
	e:=AccessEvent{Time:time.Date(2024,10,10,13,55,36,0,time.UTC),RemoteIP:"192.0.2.1",Method:"GET",Path:"/sample",Protocol:"HTTP/1.1",Status:200,Bytes:123,RequestID:"req-fixed"}
	line,err:=RenderAccess("custom","",e)
	if err!=nil||!strings.Contains(line,"\"req-fixed\""){t.Fatalf("custom fallback = %q, %v",line,err)}
}

func TestApplicationFormatRenderers(t *testing.T) {
	when := time.Date(2024, 10, 10, 13, 55, 36, 0, time.UTC)
	textLine, err := RenderApplication("text", "server", when, "info", "Server started", nil)
	if err != nil || textLine != "2024-10-10T13:55:36Z [INFO] Server started" { t.Fatalf("text sample = %q, %v", textLine, err) }
	jsonLine, err := RenderApplication("json", "error", when, "error", "Database connection failed", map[string]any{"error": "timeout"})
	if err != nil || !strings.Contains(jsonLine, `"error":"timeout"`) || !strings.Contains(jsonLine, `"level":"ERROR"`) { t.Fatalf("json sample = %q, %v", jsonLine, err) }
}
