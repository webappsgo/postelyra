package server

import (
	"testing"
	"time"

	"github.com/webappsgo/postelyra/src/scheduler"
)

func TestBuildNativeMailServiceHealthSampleRequiresFreshProbeAndNode(t *testing.T) {
	now := time.Date(2026, time.December, 18, 12, 0, 0, 0, time.UTC)
	health := scheduler.CoreHealth{Database: "ok", Cache: "error", Disk: "ok", Scheduler: "ok", UpdatedAt: now.Add(-30 * time.Second)}
	sample, err := buildNativeMailServiceHealthSample(health, " mail-node-1 ", now)
	if err != nil {
		t.Fatal(err)
	}
	if sample.NodeID != "mail-node-1" || !sample.SampledAt.Equal(now) || sample.DatabaseStatus != "ok" || sample.CacheStatus != "error" || sample.DiskStatus != "ok" || sample.SchedulerStatus != "ok" {
		t.Fatalf("health sample = %#v", sample)
	}
	if sample, err := buildNativeMailServiceHealthSample(health, "", now); err != nil || sample.NodeID != "local" {
		t.Fatalf("standalone health sample = %#v, err %v", sample, err)
	}
	stale := health
	stale.UpdatedAt = now.Add(-91 * time.Second)
	if _, err := buildNativeMailServiceHealthSample(stale, "mail-node-1", now); err == nil {
		t.Fatal("stale service health probe was sampled")
	}
	future := health
	future.UpdatedAt = now.Add(time.Minute)
	if _, err := buildNativeMailServiceHealthSample(future, "mail-node-1", now); err == nil {
		t.Fatal("future-dated service health probe was sampled")
	}
}
