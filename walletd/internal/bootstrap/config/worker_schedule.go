package config

import (
	"encoding/json"

	"github.com/crazycat-QAQ/agent-wallet/walletd/internal/domain/core"
)

const MaxPollIntervalSeconds = 3600

// Zero values mean that the operator omitted the override. Explicit JSON
// values are range-checked before they enter this structure.
type WorkerSchedule struct {
	Parallelism int
	Tasks       map[string]TaskSchedule
}

type TaskSchedule struct {
	IntervalSeconds int
	PageSize        int
}

func configObject(d *json.Decoder, field func(string) error) error {
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return ErrInvalidConfig
	}
	seen := map[string]bool{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || seen[key] {
			return ErrInvalidConfig
		}
		seen[key] = true
		if err = field(key); err != nil {
			return err
		}
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return ErrInvalidConfig
	}
	return nil
}

func scheduleInt(d *json.Decoder, max int) (int, error) {
	var value int
	if d.Decode(&value) != nil || value < 1 || value > max {
		return 0, ErrInvalidConfig
	}
	return value, nil
}

func decodeWorkerSchedule(d *json.Decoder) (WorkerSchedule, error) {
	var cfg WorkerSchedule
	err := configObject(d, func(key string) error {
		switch key {
		case "parallelism":
			var err error
			cfg.Parallelism, err = scheduleInt(d, 16)
			return err
		case "tasks":
			cfg.Tasks = make(map[string]TaskSchedule)
			return configObject(d, func(name string) error {
				if !core.ValidToken(name, 128) {
					return ErrInvalidConfig
				}
				task, err := decodeTaskSchedule(d)
				if err != nil {
					return err
				}
				cfg.Tasks[name] = task
				return nil
			})
		default:
			return ErrInvalidConfig
		}
	})
	return cfg, err
}

func decodeTaskSchedule(d *json.Decoder) (TaskSchedule, error) {
	var task TaskSchedule
	err := configObject(d, func(field string) error {
		var err error
		switch field {
		case "poll_interval_seconds":
			task.IntervalSeconds, err = scheduleInt(d, MaxPollIntervalSeconds)
		case "scan_page_size":
			task.PageSize, err = scheduleInt(d, core.MaxPageSize)
		default:
			return ErrInvalidConfig
		}
		return err
	})
	return task, err
}
