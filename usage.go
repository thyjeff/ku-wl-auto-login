package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"
	"time"

	"github.com/gofrs/flock"
)

const (
	usageInterval = 10 * time.Second
	maxUsageGap   = 30 * time.Second
	usageDate     = "2006-01-02"
)

type trafficBytes struct {
	Received uint64 `json:"received"`
	Sent     uint64 `json:"sent"`
}

type trafficSample struct {
	device string
	at     time.Time
	bytes  trafficBytes
}

type dailyUsage map[string]trafficBytes

func usagePath() (string, error) {
	path, err := configPath()
	return filepath.Join(filepath.Dir(path), "usage.json"), err
}

func readUsage(path string) (dailyUsage, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return make(dailyUsage), nil
	}
	if err != nil {
		return nil, err
	}
	days := make(dailyUsage)
	if err := json.Unmarshal(data, &days); err != nil {
		return nil, fmt.Errorf("invalid KU-WL usage history: %w", err)
	}
	if days == nil {
		return nil, errors.New("invalid KU-WL usage history")
	}
	return days, nil
}

func (days dailyUsage) add(date string, delta trafficBytes) bool {
	total, exists := days[date]
	days[date] = trafficBytes{total.Received + delta.Received, total.Sent + delta.Sent}
	return !exists || delta != (trafficBytes{})
}

func (days dailyUsage) record(before, after trafficSample) bool {
	// Use wall time so a laptop suspend cannot look like a short interval.
	elapsed := after.at.Round(0).Sub(before.at.Round(0))
	if before.device == "" || before.device != after.device || elapsed <= 0 || elapsed > maxUsageGap ||
		after.bytes.Received < before.bytes.Received || after.bytes.Sent < before.bytes.Sent {
		return false
	}
	delta := trafficBytes{after.bytes.Received - before.bytes.Received, after.bytes.Sent - before.bytes.Sent}
	first, last := before.at.Format(usageDate), after.at.Format(usageDate)
	if first == last {
		return days.add(first, delta)
	}

	// Estimate the midnight split by the fraction of the interval on each day.
	year, month, day := before.at.Date()
	midnight := time.Date(year, month, day+1, 0, 0, 0, 0, before.at.Location())
	earlier := midnight.Sub(before.at)
	if earlier <= 0 || earlier > elapsed {
		return false
	}
	proportion := func(total uint64) uint64 {
		high, low := bits.Mul64(total, uint64(earlier))
		count, _ := bits.Div64(high, low, uint64(elapsed))
		return count
	}
	part := trafficBytes{proportion(delta.Received), proportion(delta.Sent)}
	left := days.add(first, part)
	if earlier == elapsed {
		return left
	}
	right := days.add(last, trafficBytes{delta.Received - part.Received, delta.Sent - part.Sent})
	return left || right
}

func sampleTraffic() (trafficSample, error) {
	device, err := kuwlInterface()
	if err != nil || device == "" {
		return trafficSample{}, err
	}
	bytes, err := interfaceTraffic(device)
	if err != nil {
		return trafficSample{}, err
	}
	return trafficSample{device: device, at: time.Now(), bytes: bytes}, nil
}

func trackUsage() {
	if err := collectUsage(); err != nil {
		fmt.Fprintln(os.Stderr, "KU-WL usage tracking:", err)
	}
}

func collectUsage() error {
	path, err := usagePath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	// Only one watcher records usage. A second watcher can take over when
	// the first exits without counting the same traffic again.
	lock := flock.New(path + ".lock")
	if locked, err := lock.TryLockContext(context.Background(), usageInterval); err != nil || !locked {
		return err
	}
	defer lock.Close()

	days, err := readUsage(path)
	if err != nil {
		return err
	}

	ticker := time.NewTicker(usageInterval)
	defer ticker.Stop()
	var previous trafficSample
	var lastError string
	var dirty bool
	for {
		sample, err := sampleTraffic()
		dirty = days.record(previous, sample) || dirty
		previous = sample
		if dirty {
			if saveErr := writeJSON(path, days); saveErr != nil {
				err = saveErr
			} else {
				dirty = false
			}
		}
		var message string
		if err != nil {
			message = err.Error()
			if message != lastError {
				fmt.Fprintln(os.Stderr, "KU-WL usage tracking:", message)
			}
		}
		lastError = message
		<-ticker.C
	}
}

func showUsage(args []string) error {
	date := time.Now().Format(usageDate)
	if len(args) > 1 {
		return errors.New("usage: kuwl usage [YYYY-MM-DD]")
	}
	if len(args) == 1 {
		parsed, err := time.Parse(usageDate, args[0])
		if err != nil || parsed.Format(usageDate) != args[0] {
			return errors.New("enter a date as YYYY-MM-DD")
		}
		date = args[0]
	}
	path, err := usagePath()
	if err != nil {
		return err
	}
	days, err := readUsage(path)
	if err != nil {
		return err
	}
	day, found := days[date]
	if !found {
		fmt.Printf("No KU-WL usage recorded for %s. Tracking runs with kuwl watch or kuwl enable.\n", date)
		return nil
	}
	fmt.Printf("KU-WL usage for %s on this device\n", date)
	fmt.Printf("Downloaded  %s\nUploaded    %s\nTotal       %s\n",
		formatTraffic(day.Received), formatTraffic(day.Sent), formatTraffic(day.Received+day.Sent))
	if date == time.Now().Format(usageDate) {
		if c, err := loadConfig(); err == nil && planLogin(c, date, day).dailyBackup {
			fmt.Println("Today's 7.5 GB limit reached. Backup selected for the rest of the day.")
		}
	}
	fmt.Println("Measured while the watcher is running. Seraph's account-wide quota is separate.")
	return nil
}

func formatTraffic(bytes uint64) string {
	const (
		mb = 1_000_000
		gb = 1_000 * mb
	)
	switch {
	case bytes >= gb:
		return fmt.Sprintf("%.2f GB (%d bytes)", float64(bytes)/gb, bytes)
	case bytes >= mb:
		return fmt.Sprintf("%.2f MB (%d bytes)", float64(bytes)/mb, bytes)
	default:
		return fmt.Sprintf("%d bytes", bytes)
	}
}
