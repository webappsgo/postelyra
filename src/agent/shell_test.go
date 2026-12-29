package agent

import (
	"bytes"
	"testing"
)

func TestAgentShellCompletionAndInitTargets(t *testing.T) {
	for _, shell := range []string{"bash","zsh","fish","powershell","pwsh"} {
		var stdout,stderr bytes.Buffer
		if code:=printShell(&stdout,&stderr,[]string{"completions",shell}); code!=0 || stdout.Len()==0 { t.Errorf("completion for %s failed: code=%d stderr=%s",shell,code,stderr.String()) }
	}
	for _, shell := range []string{"bash","zsh","fish","powershell","pwsh","sh","dash","ksh"} {
		var stdout,stderr bytes.Buffer
		if code:=printShell(&stdout,&stderr,[]string{"init",shell}); code!=0 || stdout.Len()==0 { t.Errorf("init for %s failed: code=%d stderr=%s",shell,code,stderr.String()) }
	}
	var stdout,stderr bytes.Buffer
	if code:=printShell(&stdout,&stderr,[]string{"completions","dash"}); code!=2 { t.Errorf("dash completions exit = %d, want 2",code) }
}
