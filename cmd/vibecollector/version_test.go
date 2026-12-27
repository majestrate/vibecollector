package main

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"

	"github.com/majestrate/vibecollector/internal/version"
)

func TestLogVersion(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	logVersion()

	var line struct {
		Level   string `json:"level"`
		Msg     string `json:"msg"`
		Version string `json:"version"`
	}
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatal(err, buf.String())
	}
	if line.Level != "INFO" || line.Msg != "vibecollector" || line.Version != version.Version {
		t.Fatalf("%+v", line)
	}
}
