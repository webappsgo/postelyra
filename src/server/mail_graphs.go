package server

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/webappsgo/postelyra/src/common/i18n"
)

type adminGraphChart struct {
	ID          string
	Title       string
	Description string
	Unit        string
	XAxis       string
	Labels      []adminGraphLabel
	Series      []adminGraphSeries
}

type adminGraphLabel struct {
	X    float64
	Y    float64
	Text string
}

type adminGraphSeries struct {
	Label string
	Class string
	Path  string
	Dots  []adminGraphDot
}

type adminGraphDot struct {
	X float64
	Y float64
}

type mailQueueGraphPoint struct {
	Timestamp        int64
	QueueDepth       int64
	QueuedBytes      int64
	OldestAgeSeconds int64
}

type mailGraphMetric struct {
	labelKey string
	class    string
	value    func(mailStatsGraphPoint) int64
}

func buildMailGraphCharts(lang string, points []mailStatsGraphPoint, now time.Time) []adminGraphChart {
	const (
		pointCount = 168
		left       = 64.0
		top        = 24.0
		width      = 864.0
		height     = 280.0
	)
	end := now.UTC().Truncate(time.Hour)
	start := end.Add(-time.Duration(pointCount-1) * time.Hour)
	byHour := make(map[int64]mailStatsGraphPoint, len(points))
	for _, point := range points {
		hour := time.Unix(point.Timestamp, 0).UTC().Truncate(time.Hour)
		if hour.Before(start) || hour.After(end) {
			continue
		}
		point.Timestamp = hour.Unix()
		byHour[point.Timestamp] = point
	}
	window := make([]mailStatsGraphPoint, pointCount)
	sampled := make([]bool, pointCount)
	for index := range window {
		hour := start.Add(time.Duration(index) * time.Hour)
		point, exists := byHour[hour.Unix()]
		window[index] = point
		window[index].Timestamp = hour.Unix()
		sampled[index] = exists
	}
	hasSample := false
	for _, exists := range sampled {
		hasSample = hasSample || exists
	}
	if !hasSample {
		return nil
	}

	volumeMetrics := []mailGraphMetric{
		{labelKey: "sent", class: "page-mail-graph-series-1", value: func(p mailStatsGraphPoint) int64 { return p.Sent }},
		{labelKey: "received", class: "page-mail-graph-series-2", value: func(p mailStatsGraphPoint) int64 { return p.Received }},
		{labelKey: "bounced", class: "page-mail-graph-series-3", value: func(p mailStatsGraphPoint) int64 { return p.Bounced }},
		{labelKey: "deferred", class: "page-mail-graph-series-4", value: func(p mailStatsGraphPoint) int64 { return p.Deferred }},
		{labelKey: "spam", class: "page-mail-graph-series-5", value: func(p mailStatsGraphPoint) int64 { return p.Spam }},
		{labelKey: "malware", class: "page-mail-graph-series-6", value: func(p mailStatsGraphPoint) int64 { return p.Virus }},
		{labelKey: "delivered", class: "page-mail-graph-series-7", value: func(p mailStatsGraphPoint) int64 { return p.Delivered }},
		{labelKey: "rejected", class: "page-mail-graph-series-8", value: func(p mailStatsGraphPoint) int64 { return p.Rejected }},
	}
	volumeChart := adminGraphChart{
		ID:          "mail-volume",
		Title:       i18n.Translate(lang, "server_admin.mail_graphs.title_volume"),
		Description: i18n.Translate(lang, "server_admin.mail_graphs.description_volume"),
		Unit:        i18n.Translate(lang, "server_admin.mail_graphs.unit_messages"),
		Labels:      mailGraphLabels(window, start, left, top, width, height, maxMailGraphValue(window, volumeMetrics)),
	}
	volumeMaximum := maxMailGraphValue(window, volumeMetrics)
	for _, metric := range volumeMetrics {
		path, dots := mailGraphPath(window, sampled, metric.value, volumeMaximum, left, top, width, height)
		volumeChart.Series = append(volumeChart.Series, adminGraphSeries{
			Label: i18n.Translate(lang, "server_admin.mail_graphs."+metric.labelKey),
			Class: metric.class,
			Path:  path,
			Dots:  dots,
		})
	}

	byteMetric := []mailGraphMetric{{labelKey: "bytes", class: "page-mail-graph-series-1", value: func(p mailStatsGraphPoint) int64 { return p.Bytes }}}
	byteMaximum := maxMailGraphValue(window, byteMetric)
	byteChart := adminGraphChart{
		ID:          "mail-volume-bytes",
		Title:       i18n.Translate(lang, "server_admin.mail_graphs.title_bytes"),
		Description: i18n.Translate(lang, "server_admin.mail_graphs.description_bytes"),
		Unit:        i18n.Translate(lang, "server_admin.mail_graphs.unit_bytes"),
		Labels:      mailGraphLabels(window, start, left, top, width, height, byteMaximum),
	}
	bytePath, byteDots := mailGraphPath(window, sampled, byteMetric[0].value, byteMaximum, left, top, width, height)
	byteChart.Series = []adminGraphSeries{{
		Label: i18n.Translate(lang, "server_admin.mail_graphs.bytes"),
		Class: byteMetric[0].class,
		Path:  bytePath,
		Dots:  byteDots,
	}}
	return []adminGraphChart{volumeChart, byteChart}
}

func buildMailQueueGraphCharts(lang string, points []mailQueueGraphPoint, now time.Time) []adminGraphChart {
	const (
		pointCount = 7 * 24 * 60
		left       = 64.0
		top        = 24.0
		width      = 864.0
		height     = 280.0
	)
	end := now.UTC().Truncate(time.Minute)
	start := end.Add(-time.Duration(pointCount-1) * time.Minute)
	byMinute := make(map[int64]mailQueueGraphPoint, len(points))
	for _, point := range points {
		minute := time.Unix(point.Timestamp, 0).UTC().Truncate(time.Minute)
		if minute.Before(start) || minute.After(end) {
			continue
		}
		point.Timestamp = minute.Unix()
		byMinute[point.Timestamp] = point
	}
	window := make([]mailStatsGraphPoint, pointCount)
	sampled := make([]bool, pointCount)
	for index := range window {
		minute := start.Add(time.Duration(index) * time.Minute)
		point, exists := byMinute[minute.Unix()]
		window[index] = mailStatsGraphPoint{
			Timestamp: minute.Unix(),
			Sent:      nonnegative(point.QueueDepth),
			Bytes:     nonnegative(point.OldestAgeSeconds),
		}
		sampled[index] = exists
	}
	hasSample := false
	for _, exists := range sampled {
		hasSample = hasSample || exists
	}
	if !hasSample {
		return nil
	}

	metrics := []struct {
		id, titleKey, descriptionKey, labelKey, class, unitKey string
		value                                                  func(mailStatsGraphPoint) int64
	}{
		{
			id: "mail-queue-depth", titleKey: "title_queue_depth", descriptionKey: "description_queue_depth",
			labelKey: "queue_depth", class: "page-mail-graph-series-1", unitKey: "unit_messages",
			value: func(point mailStatsGraphPoint) int64 { return point.Sent },
		},
		{
			id: "mail-queue-oldest-age", titleKey: "title_queue_oldest_age", descriptionKey: "description_queue_oldest_age",
			labelKey: "queue_oldest_age", class: "page-mail-graph-series-2", unitKey: "unit_seconds",
			value: func(point mailStatsGraphPoint) int64 { return point.Bytes },
		},
	}
	charts := make([]adminGraphChart, 0, len(metrics))
	for _, metric := range metrics {
		maximum := maxMailGraphValue(window, []mailGraphMetric{{value: metric.value}})
		path, dots := mailGraphPath(window, sampled, metric.value, maximum, left, top, width, height)
		charts = append(charts, adminGraphChart{
			ID:          metric.id,
			Title:       i18n.Translate(lang, "server_admin.mail_graphs."+metric.titleKey),
			Description: i18n.Translate(lang, "server_admin.mail_graphs."+metric.descriptionKey),
			Unit:        i18n.Translate(lang, "server_admin.mail_graphs."+metric.unitKey),
			XAxis:       i18n.Translate(lang, "server_admin.mail_graphs.x_axis_minute"),
			Labels:      mailQueueGraphLabels(start, pointCount, left, top, width, height, maximum),
			Series: []adminGraphSeries{{
				Label: i18n.Translate(lang, "server_admin.mail_graphs."+metric.labelKey),
				Class: metric.class,
				Path:  path,
				Dots:  dots,
			}},
		})
	}
	return charts
}

func mailQueueGraphLabels(start time.Time, pointCount int, left, top, width, height float64, maximum int64) []adminGraphLabel {
	labels := make([]adminGraphLabel, 0, 14)
	for index := 0; index <= 4; index++ {
		value := maximum * int64(index) / 4
		y := top + height - height*float64(index)/4
		labels = append(labels, adminGraphLabel{X: left - 10, Y: y + 4, Text: fmt.Sprint(value)})
	}
	for index := 0; index < pointCount; index += 24 * 60 {
		x := left + width*float64(index)/float64(pointCount-1)
		labels = append(labels, adminGraphLabel{X: x, Y: top + height + 22, Text: start.Add(time.Duration(index) * time.Minute).Format("2006-01-02")})
	}
	lastIndex := pointCount - 1
	if lastIndex%(24*60) != 0 {
		labels = append(labels, adminGraphLabel{X: left + width, Y: top + height + 22, Text: start.Add(time.Duration(lastIndex) * time.Minute).Format("2006-01-02")})
	}
	return labels
}

func maxMailGraphValue(points []mailStatsGraphPoint, metrics []mailGraphMetric) int64 {
	maximum := int64(0)
	for _, point := range points {
		for _, metric := range metrics {
			value := nonnegative(metric.value(point))
			if value > maximum {
				maximum = value
			}
		}
	}
	if maximum < 1 {
		return 1
	}
	return maximum
}

func mailGraphLabels(points []mailStatsGraphPoint, start time.Time, left, top, width, height float64, maximum int64) []adminGraphLabel {
	labels := make([]adminGraphLabel, 0, 12)
	for index := 0; index <= 4; index++ {
		value := maximum * int64(index) / 4
		y := top + height - height*float64(index)/4
		labels = append(labels, adminGraphLabel{X: left - 10, Y: y + 4, Text: fmt.Sprint(value)})
	}
	if len(points) < 2 {
		return labels
	}
	for index := 0; index < len(points); index += 24 {
		x := left + width*float64(index)/float64(len(points)-1)
		labels = append(labels, adminGraphLabel{X: x, Y: top + height + 22, Text: start.Add(time.Duration(index) * time.Hour).Format("2006-01-02")})
	}
	lastIndex := len(points) - 1
	if lastIndex%24 != 0 {
		x := left + width
		labels = append(labels, adminGraphLabel{X: x, Y: top + height + 22, Text: start.Add(time.Duration(lastIndex) * time.Hour).Format("2006-01-02")})
	}
	return labels
}

func mailGraphPath(points []mailStatsGraphPoint, sampled []bool, value func(mailStatsGraphPoint) int64, maximum int64, left, top, width, height float64) (string, []adminGraphDot) {
	if maximum < 1 {
		maximum = 1
	}
	var output strings.Builder
	dots := make([]adminGraphDot, 0)
	segmentStart := 0
	segmentLength := 0
	finishSegment := func() {
		if segmentLength == 1 {
			dots = append(dots, mailGraphCoordinate(points, value, maximum, left, top, width, height, segmentStart))
		}
		segmentLength = 0
	}
	for index := range points {
		if index >= len(sampled) || !sampled[index] {
			finishSegment()
			continue
		}
		coordinate := mailGraphCoordinate(points, value, maximum, left, top, width, height, index)
		if segmentLength == 0 {
			segmentStart = index
			_, _ = fmt.Fprintf(&output, "M%.2f %.2f", coordinate.X, coordinate.Y)
		} else {
			_, _ = fmt.Fprintf(&output, " L%.2f %.2f", coordinate.X, coordinate.Y)
		}
		segmentLength++
	}
	finishSegment()
	return output.String(), dots
}

func mailGraphCoordinate(points []mailStatsGraphPoint, value func(mailStatsGraphPoint) int64, maximum int64, left, top, width, height float64, index int) adminGraphDot {
	x := left + width*float64(index)/math.Max(1, float64(len(points)-1))
	y := top + height - height*float64(nonnegative(value(points[index])))/float64(maximum)
	return adminGraphDot{X: x, Y: y}
}

func nonnegative(value int64) int64 {
	if value < 0 {
		return 0
	}
	return value
}
