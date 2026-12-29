package metrics

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/mem"
)

// SystemSource provides host resource readings; implementations must not retain request data.
type SystemSource interface {
	CPUPercent(context.Context) (float64, error)
	Memory(context.Context) (used, total uint64, percent float64, err error)
	Disk(context.Context, string) (used, total uint64, percent float64, err error)
}

type hostSystemSource struct{}

// SystemSnapshot is one bounded reading of the host resources shown in the admin dashboard.
type SystemSnapshot struct {
	CPUPercent       float64
	MemoryUsedBytes  uint64
	MemoryTotalBytes uint64
	MemoryPercent    float64
	DiskUsedBytes    uint64
	DiskTotalBytes   uint64
	DiskPercent      float64
}

// ReadSystemSnapshot reads host resources through the configured source.
func ReadSystemSnapshot(ctx context.Context, path string, source SystemSource) (SystemSnapshot, error) {
	if ctx == nil {
		return SystemSnapshot{}, errors.New("system resource context is nil")
	}
	if source == nil {
		source = hostSystemSource{}
	}
	var snapshot SystemSnapshot
	var failures []error
	if value, err := source.CPUPercent(ctx); err != nil {
		failures = append(failures, fmt.Errorf("read system CPU usage: %w", err))
	} else {
		snapshot.CPUPercent = value
	}
	if used, total, percent, err := source.Memory(ctx); err != nil {
		failures = append(failures, fmt.Errorf("read system memory usage: %w", err))
	} else {
		snapshot.MemoryUsedBytes, snapshot.MemoryTotalBytes, snapshot.MemoryPercent = used, total, percent
	}
	if path == "" {
		path = "/"
	}
	if used, total, percent, err := source.Disk(ctx, path); err != nil {
		failures = append(failures, fmt.Errorf("read system disk usage: %w", err))
	} else {
		snapshot.DiskUsedBytes, snapshot.DiskTotalBytes, snapshot.DiskPercent = used, total, percent
	}
	return snapshot, errors.Join(failures...)
}

func (hostSystemSource) CPUPercent(ctx context.Context) (float64, error) {
	values, err := cpu.PercentWithContext(ctx, 0, false)
	if err != nil || len(values) == 0 {
		return 0, err
	}
	return values[0], nil
}

func (hostSystemSource) Memory(ctx context.Context) (uint64, uint64, float64, error) {
	value, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return 0, 0, 0, err
	}
	return value.Used, value.Total, value.UsedPercent, nil
}

func (hostSystemSource) Disk(ctx context.Context, path string) (uint64, uint64, float64, error) {
	value, err := disk.UsageWithContext(ctx, path)
	if err != nil {
		return 0, 0, 0, err
	}
	return value.Used, value.Total, value.UsedPercent, nil
}

// Collector refreshes optional host and Go runtime metrics on a bounded interval.
type Collector struct {
	metrics   *Metrics
	dataDir   string
	interval  time.Duration
	source    SystemSource
	mu        sync.Mutex
	lastGC    uint32
	lastPause uint64
}

// NewCollector creates a collector for optional host and runtime metric families.
func NewCollector(metrics *Metrics, dataDir string, interval time.Duration, source SystemSource) *Collector {
	if interval <= 0 {
		interval = 15 * time.Second
	}
	if source == nil {
		source = hostSystemSource{}
	}
	return &Collector{metrics: metrics, dataDir: dataDir, interval: interval, source: source}
}

// Start performs an initial collection and then refreshes until ctx is cancelled.
func (c *Collector) Start(ctx context.Context) {
	if ctx == nil || c == nil || c.metrics == nil {
		return
	}
	c.Collect(ctx)
	go func() {
		ticker := time.NewTicker(c.interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				c.Collect(ctx)
			}
		}
	}()
}

// Collect refreshes available optional gauges; failures leave the last sample intact.
func (c *Collector) Collect(ctx context.Context) {
	if c == nil || c.metrics == nil || ctx == nil {
		return
	}
	m := c.metrics
	if m.SystemCPUUsage != nil {
		if value, err := c.source.CPUPercent(ctx); err == nil {
			m.SystemCPUUsage.Set(value)
		}
		if used, total, percent, err := c.source.Memory(ctx); err == nil {
			m.SystemMemoryUsed.Set(float64(used))
			m.SystemMemoryTotal.Set(float64(total))
			m.SystemMemoryUsage.Set(percent)
		}
		if c.dataDir != "" {
			if used, total, percent, err := c.source.Disk(ctx, c.dataDir); err == nil {
				m.SystemDiskUsed.WithLabelValues(c.dataDir).Set(float64(used))
				m.SystemDiskTotal.WithLabelValues(c.dataDir).Set(float64(total))
				m.SystemDiskUsage.WithLabelValues(c.dataDir).Set(percent)
			}
		}
	}
	if m.GoGoroutines == nil {
		return
	}
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	m.GoGoroutines.Set(float64(runtime.NumGoroutine()))
	m.GoMemAlloc.Set(float64(stats.Alloc))
	m.GoMemSys.Set(float64(stats.Sys))
	c.mu.Lock()
	if stats.NumGC > c.lastGC {
		m.GoGCRuns.Add(float64(stats.NumGC - c.lastGC))
		c.lastGC = stats.NumGC
	}
	if stats.PauseTotalNs > c.lastPause {
		m.GoGCPauseTotal.Add(float64(stats.PauseTotalNs-c.lastPause) / float64(time.Second))
		c.lastPause = stats.PauseTotalNs
	}
	c.mu.Unlock()
}
