package logger

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestDebugLog_Enabled(t *testing.T) {
	originalEnabled := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = originalEnabled })
	debugLogEnabled = true

	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	DebugLog("test message %s", "value")

	output := buf.String()
	if !strings.Contains(output, "test message value") {
		t.Errorf("expected log output to contain 'test message value', got %q", output)
	}
}

func TestDebugLog_Disabled(t *testing.T) {
	originalEnabled := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = originalEnabled })
	debugLogEnabled = false

	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	DebugLog("this should not appear")

	output := buf.String()
	if output != "" {
		t.Errorf("expected no log output when debug disabled, got %q", output)
	}
}

func TestIsDebugLogEnabled(t *testing.T) {
	originalEnabled := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = originalEnabled })

	debugLogEnabled = true
	if !IsDebugLogEnabled() {
		t.Error("expected IsDebugLogEnabled to return true")
	}

	debugLogEnabled = false
	if IsDebugLogEnabled() {
		t.Error("expected IsDebugLogEnabled to return false")
	}
}

func TestDebugLog_FormatString(t *testing.T) {
	originalEnabled := debugLogEnabled
	t.Cleanup(func() { debugLogEnabled = originalEnabled })
	debugLogEnabled = true

	var buf bytes.Buffer
	oldWriter := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(oldWriter) })

	DebugLog("count: %d, name: %s", 42, "test")

	output := buf.String()
	if !strings.Contains(output, "count: 42, name: test") {
		t.Errorf("expected formatted log output, got %q", output)
	}
}
