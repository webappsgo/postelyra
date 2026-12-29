package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPIDFileLocksAndRemovesOnlyCurrentProcess(t *testing.T) {
	path:=filepath.Join(t.TempDir(),"run","agent.pid")
	remove,err:=acquirePIDFile(path)
	if err!=nil { t.Fatal(err) }
	data,err:=os.ReadFile(path)
	if err!=nil || strings.TrimSpace(string(data))=="" { t.Fatalf("PID file not written: %q %v",data,err) }
	if _,err:=acquirePIDFile(path); err==nil { t.Fatal("second process acquired an active PID file") }
	remove()
	if _,err:=os.Stat(path); !os.IsNotExist(err) { t.Fatalf("PID file was not removed: %v",err) }
}
