package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLoadLibSQLSettingsMovesURLTokenToTopLevelSecretAndPersistsSource(t *testing.T) {
	directory:=t.TempDir()
	configPath:=filepath.Join(directory,"server.yml")
	urlValue:="libsql://mail.example.test?authToken=secret-token"
	if err:=os.WriteFile(configPath,[]byte("db:\n  driver: libsql\n  url: "+urlValue+"\n"),0600);err!=nil { t.Fatal(err) }
	cfg:=&Config{}
	cfg.Server.Database.Driver="libsql"
	cfg.Server.Database.URL=urlValue
	if err:=loadLibSQLSettings(configPath,cfg,false);err!=nil { t.Fatal(err) }
	if cfg.Server.Database.URL!="libsql://mail.example.test" || cfg.Server.Database.Token!="secret-token" { t.Fatalf("libSQL runtime settings = %#v",cfg.Server.Database) }
	configData,err:=os.ReadFile(configPath);if err!=nil { t.Fatal(err) }
	if strings.Contains(string(configData),"secret-token") || !strings.Contains(string(configData),"url: libsql://mail.example.test") { t.Fatalf("normalized URL source = %s",configData) }
	secretData,err:=os.ReadFile(filepath.Join(directory,"secrets.yml"));if err!=nil { t.Fatal(err) }
	var secrets map[string]any
	if err:=yaml.Unmarshal(secretData,&secrets);err!=nil { t.Fatal(err) }
	db,ok:=secrets["db"].(map[string]any)
	if !ok || db["token"]!="secret-token" { t.Fatalf("libSQL top-level secret = %#v",secrets["db"]) }
}
