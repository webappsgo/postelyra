package server

import (
	"strings"
	"testing"
	"time"
)

func TestBuildMailGraphChartsUsesSevenDayUTCWindow(t *testing.T) {
	now := time.Date(2025, time.February, 8, 15, 22, 0, 0, time.FixedZone("local", -5*60*60))
	end := now.UTC().Truncate(time.Hour)
	start := end.Add(-167 * time.Hour)
	points := []mailStatsGraphPoint{
		{Timestamp: start.Add(24 * time.Hour).Unix(), Sent: 4, Delivered: 3, Rejected: 2, Bytes: 4096},
		{Timestamp: start.Add(-time.Hour).Unix(), Sent: 900},
	}
	charts := buildMailGraphCharts("en", points, now)
	if len(charts) != 2 {
		t.Fatalf("chart count = %d, want 2", len(charts))
	}
	if got, want := len(charts[0].Series), 8; got != want {
		t.Fatalf("volume series count = %d, want %d", got, want)
	}
	if charts[0].Series[6].Label != "Delivered" || charts[0].Series[7].Label != "Rejected" {
		t.Fatalf("delivery outcome series labels = %q, %q", charts[0].Series[6].Label, charts[0].Series[7].Label)
	}
	if got, want := len(charts[1].Series), 1; got != want {
		t.Fatalf("byte series count = %d, want %d", got, want)
	}
	if got, want := len(charts[0].Series[0].Dots), 1; got != want {
		t.Fatalf("isolated sample marker count = %d, want %d", got, want)
	}
	x := charts[0].Series[0].Dots[0].X
	y := charts[0].Series[0].Dots[0].Y
	wantX := 64 + 864*24.0/167
	if x < wantX-0.01 || x > wantX+0.01 || y != 24 {
		t.Fatalf("event coordinate = (%v,%v), want x near %v and y 24", x, y, wantX)
	}
	if !strings.Contains(charts[0].Labels[5].Text, start.Format("2006-01-02")) {
		t.Errorf("first time label is missing: %+v", charts[0].Labels)
	}
}

func TestBuildMailGraphChartsShowsEmptyForNoCounters(t *testing.T) {
	now := time.Date(2025, time.June, 1, 12, 0, 0, 0, time.UTC)
	charts := buildMailGraphCharts("en", nil, now)
	if len(charts) != 0 {
		t.Fatalf("empty mail data produced %d charts, want none", len(charts))
	}
}

func TestBuildMailGraphChartsLeaveGapsForUnrecordedHours(t *testing.T) {
	now := time.Date(2025, time.June, 1, 12, 0, 0, 0, time.UTC)
	start := now.Add(-167 * time.Hour)
	charts := buildMailGraphCharts("en", []mailStatsGraphPoint{
		{Timestamp: start.Unix(), Sent: 5},
		{Timestamp: start.Add(time.Hour).Unix(), Sent: 4},
		{Timestamp: start.Add(3 * time.Hour).Unix(), Sent: 3},
	}, now)
	if len(charts) != 2 {
		t.Fatalf("chart count = %d, want 2", len(charts))
	}
	path := charts[0].Series[0].Path
	if got := strings.Count(path, "M"); got != 2 {
		t.Fatalf("sent path = %q, want separate segments around the missing hour", path)
	}
	if got := strings.Count(path, "L"); got != 1 {
		t.Fatalf("sent path = %q, want one line between consecutive samples", path)
	}
	if got := len(charts[0].Series[0].Dots); got != 1 {
		t.Fatalf("isolated post-gap sample markers = %d, want 1", got)
	}
}
