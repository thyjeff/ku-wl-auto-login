package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestDailyUsage(t *testing.T) {
	start := time.Date(2026, 12, 15, 23, 59, 55, 0, time.FixedZone("local", 19800))
	first := trafficSample{"wlan0", start, trafficBytes{1000, 500}}
	second := trafficSample{"wlan0", start.Add(10 * time.Second), trafficBytes{1201, 620}}
	days := make(dailyUsage)

	if !days.record(first, second) {
		t.Fatal("midnight interval was discarded")
	}
	if want := (trafficBytes{100, 60}); days["2026-12-15"] != want {
		t.Fatalf("previous day = %+v, want %+v", days["2026-12-15"], want)
	}
	if want := (trafficBytes{101, 60}); days["2026-12-16"] != want {
		t.Fatalf("new day = %+v, want %+v", days["2026-12-16"], want)
	}

	third := trafficSample{"wlan0", start.Add(20 * time.Second), trafficBytes{1216, 625}}
	if !days.record(second, third) {
		t.Fatal("same-day traffic was discarded")
	}
	path := filepath.Join(t.TempDir(), "usage.json")
	if err := writeJSON(path, days); err != nil {
		t.Fatal(err)
	}
	history, err := readUsage(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (trafficBytes{116, 65}); history["2026-12-16"] != want {
		t.Fatalf("saved total = %+v, want %+v", history["2026-12-16"], want)
	}
}

func TestUsageSkipsUnobservedTraffic(t *testing.T) {
	now := time.Now()
	good := trafficSample{"wlan0", now, trafficBytes{200, 100}}
	cases := []struct {
		name   string
		before trafficSample
		after  trafficSample
	}{
		{"first sample", trafficSample{}, good},
		{"disconnected", good, trafficSample{}},
		{"different device", good, trafficSample{"wlan1", now.Add(time.Second), trafficBytes{400, 200}}},
		{"counter reset", good, trafficSample{"wlan0", now.Add(time.Second), trafficBytes{20, 200}}},
		{"long gap", good, trafficSample{"wlan0", now.Add(time.Minute), trafficBytes{400, 200}}},
		{"clock moved back", good, trafficSample{"wlan0", now.Add(-time.Second), trafficBytes{400, 200}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			days := make(dailyUsage)
			if days.record(tc.before, tc.after) || len(days) != 0 {
				t.Fatal("unobserved traffic was counted")
			}
		})
	}
}
