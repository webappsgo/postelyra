package agent

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AgentLogger struct {
	mu sync.Mutex
	path string
	file *os.File
	logger *slog.Logger
	level slog.Level
	period time.Duration
	maxSize int64
	keep int
	opened time.Time
}

func OpenAgentLogger(cfg LogConfig, logDir string) (*AgentLogger, error) {
	path := strings.TrimSpace(cfg.File)
	if path == "" { path = filepath.Join(logDir, "agent.log") }
	if !filepath.IsAbs(path) { path = filepath.Join(logDir, path) }
	if err := rejectSymlinkPath(filepath.Dir(path)); err != nil { return nil, err }
	if err := ensurePrivateDirectory(filepath.Dir(path)); err != nil { return nil, agentErrorf("agent.cli.error.create_agent_log_directory","create agent log directory",nil,err) }
	if err := secureExistingPrivateFile(path); err != nil { return nil, err }
	period, maxSize, err := parseRotation(cfg.Rotate)
	if err != nil { return nil, err }
	keep := 0
	if cfg.Keep != "" && cfg.Keep != "none" { keep, err = strconv.Atoi(cfg.Keep); if err != nil || keep < 0 || keep > 1000 { return nil, fmt.Errorf("invalid log.keep value") } }
	level := slog.LevelInfo
	switch cfg.Level { case "debug": level = slog.LevelDebug; case "warn": level = slog.LevelWarn; case "error": level = slog.LevelError }
	logger := &AgentLogger{path:path, level:level, period:period, maxSize:maxSize, keep:keep}
	if err := logger.open(); err != nil { return nil, err }
	return logger, nil
}

func parseRotation(value string) (time.Duration, int64, error) {
	period, maxSize := 7*24*time.Hour, int64(50<<20)
	if strings.TrimSpace(value) == "" { return period, maxSize, nil }
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(strings.ToLower(part))
		switch part {
		case "daily": period = 24*time.Hour
		case "weekly": period = 7*24*time.Hour
		case "monthly": period = 30*24*time.Hour
		default:
			if strings.HasSuffix(part,"mb") { n, err := strconv.ParseInt(strings.TrimSuffix(part,"mb"),10,64); if err != nil || n < 1 { return 0,0,fmt.Errorf("invalid log rotation size") }; maxSize=n<<20
			} else if strings.HasSuffix(part,"gb") { n, err := strconv.ParseInt(strings.TrimSuffix(part,"gb"),10,64); if err != nil || n < 1 { return 0,0,fmt.Errorf("invalid log rotation size") }; maxSize=n<<30
			} else { return 0,0,fmt.Errorf("invalid log rotation policy") }
		}
	}
	return period,maxSize,nil
}

func (l *AgentLogger) open() error {
	file, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil { return agentErrorf("agent.cli.error.open_agent_log","open agent log",nil,err) }
	if err := file.Chmod(0600); err != nil { _ = file.Close(); return err }
	l.file=file
	info, err := file.Stat()
	if err != nil { _ = file.Close(); return err }
	l.opened=info.ModTime()
	handler:=slog.NewTextHandler(io.Writer(file),&slog.HandlerOptions{Level:l.level})
	l.logger=slog.New(handler)
	return nil
}

func (l *AgentLogger) Close() error { l.mu.Lock(); defer l.mu.Unlock(); if l.file==nil { return nil }; err:=l.file.Close(); l.file=nil; return err }
func (l *AgentLogger) Info(message string, args ...any) { l.write(slog.LevelInfo,message,args...) }
func (l *AgentLogger) Warn(message string, args ...any) { l.write(slog.LevelWarn,message,args...) }
func (l *AgentLogger) Error(message string, args ...any) { l.write(slog.LevelError,message,args...) }

func (l *AgentLogger) write(level slog.Level, message string, args ...any) {
	l.mu.Lock(); defer l.mu.Unlock()
	if l.file==nil { return }
	info, err:=l.file.Stat()
	if err==nil && (info.Size()>=l.maxSize || time.Since(l.opened)>=l.period) { if l.rotate()!=nil { return } }
	switch level { case slog.LevelInfo:l.logger.Info(message,args...); case slog.LevelWarn:l.logger.Warn(message,args...); case slog.LevelError:l.logger.Error(message,args...); default:l.logger.Debug(message,args...) }
}

func (l *AgentLogger) rotate() error {
	if err:=l.file.Close(); err!=nil { return err }
	stamp:=time.Now().UTC().Format("20060102T150405Z")
	rotated:=l.path+"."+stamp
	if err:=os.Rename(l.path,rotated); err!=nil { _=l.open(); return err }
	if l.keep==0 { _=os.Remove(rotated) } else {
		matches,_:=filepath.Glob(l.path+".*")
		sort.Strings(matches)
		for len(matches)>l.keep { _=os.Remove(matches[0]); matches=matches[1:] }
	}
	return l.open()
}
