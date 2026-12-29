package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/webappsgo/postelyra/src/config"
)

func TestRenderLogSampleIsFixedAndIncludesRequestID(t *testing.T) {
	first,err:=renderLogSample("access","apache","");if err!=nil{t.Fatal(err)}
	second,err:=renderLogSample("access","apache","");if err!=nil{t.Fatal(err)}
	if first!=second||!strings.Contains(first,"192.0.2.1")||!strings.Contains(first,"sample-request-id"){t.Fatalf("unexpected sample %q / %q",first,second)}
	if _,err:=renderLogSample("access","custom","{unknown}");err==nil{t.Fatal("invalid custom variable accepted")}
}

func TestRenderLogSampleCoversEachLogKind(t *testing.T) {
	for _, test := range []struct{ kind, format string }{{"access", "json"}, {"server", "json"}, {"error", "text"}, {"audit", "json"}, {"security", "cef"}, {"debug", "text"}} {
		if line, err := renderLogSample(test.kind, test.format, ""); err != nil || line == "" { t.Errorf("render %s/%s: line=%q err=%v", test.kind, test.format, line, err) }
	}
	if _, err := renderLogSample("server", "fail2ban", ""); err == nil { t.Fatal("accepted a format outside the server kind") }
}

func TestLogFormatAPIValuesExposeBothCustomKeys(t *testing.T) {
	settings:=config.DefaultLogFormatSettings();settings.Custom="{remote_ip}";settings.AccessCustom="{request_id}"
	values:=logFormatNestedValues(settings)
	access:=values["access"].(map[string]any)
	if values["custom"]!="{remote_ip}"||access["custom"]!="{request_id}"{t.Fatalf("custom values missing: %#v",values)}
}

func TestLogSettingsPatchIsNestedAndRejectsUnknownKeys(t *testing.T) {
	settings := config.DefaultLogFormatSettings()
	var patch map[string]json.RawMessage
	if err := json.Unmarshal([]byte(`{"access":{"type":"json"},"compress":true,"syslog":{"enabled":false}}`), &patch); err != nil { t.Fatal(err) }
	keys, err := applyLogSettingsPatch(&settings, patch)
	if err != nil { t.Fatal(err) }
	if settings.AccessType != "json" || !settings.Compress || settings.SyslogEnabled || len(keys) != 3 { t.Fatalf("unexpected patch result: %#v keys=%v", settings, keys) }
	before := settings
	if _, err := applyLogSettingsPatch(&settings, map[string]json.RawMessage{"access": json.RawMessage(`{"unknown":"x"}`)}); err == nil { t.Fatal("unknown nested key was accepted") }
	if settings != before { t.Fatalf("invalid patch changed settings: before=%#v after=%#v", before, settings) }
}

func TestSuccessfulHealthAccessSuppressionIsNarrow(t *testing.T) {
	for _,path:=range []string{"/server/healthz","/api/v1/server/healthz","/api/healthz","/healthz"}{if !successfulHealthAccess("GET",path,200){t.Errorf("success health path %s was not suppressed",path)}}
	for _,test:=range []struct{method,path string;status int}{{"POST","/server/healthz",200},{"GET","/server/healthz",503},{"GET","/server/healthz/extra",200},{"GET","/ordinary",200}}{if successfulHealthAccess(test.method,test.path,test.status){t.Errorf("unexpected suppression: %#v",test)}}
}
