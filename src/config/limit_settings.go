package config

import (
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
)

// ParseByteSize converts a positive decimal size with a unit to bytes.
func ParseByteSize(value string) (int64, error) {
	trimmed := strings.TrimSpace(value)
	unitStart := len(trimmed)
	for unitStart > 0 && ((trimmed[unitStart-1] >= 'A' && trimmed[unitStart-1] <= 'Z') || (trimmed[unitStart-1] >= 'a' && trimmed[unitStart-1] <= 'z')) {
		unitStart--
	}
	if unitStart == 0 || unitStart == len(trimmed) {
		return 0, fmt.Errorf("size must contain a number and unit")
	}
	number, err := strconv.ParseFloat(strings.TrimSpace(trimmed[:unitStart]), 64)
	if err != nil || number <= 0 || math.IsNaN(number) || math.IsInf(number, 0) {
		return 0, fmt.Errorf("size must be a positive number")
	}
	units := map[string]float64{
		"B": 1, "KB": 1000, "MB": 1000 * 1000, "GB": 1000 * 1000 * 1000,
		"KIB": 1024, "MIB": 1024 * 1024, "GIB": 1024 * 1024 * 1024,
	}
	multiplier, ok := units[strings.ToUpper(strings.TrimSpace(trimmed[unitStart:]))]
	if !ok {
		return 0, fmt.Errorf("unsupported size unit")
	}
	bytes := number * multiplier
	const maxInt64 = int64(^uint64(0) >> 1)
	if bytes >= float64(maxInt64) || math.Trunc(bytes) != bytes {
		return 0, fmt.Errorf("size is outside the supported byte range")
	}
	return int64(bytes), nil
}

func defaultMaxActiveRequests() int {
	limit := runtime.NumCPU() * 64
	if limit < 32 {
		return 32
	}
	if limit > 4096 {
		return 4096
	}
	return limit
}

// DefaultMaxActiveRequests returns the CPU-scaled default request concurrency.
func DefaultMaxActiveRequests() int {
	return defaultMaxActiveRequests()
}
