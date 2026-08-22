// Package logging provides a minimal structured logger that emits JSON lines
// to stdout. It is used by the request log middleware and background tasks so
// that operational logs are machine-parseable.
package logging

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"
)

// Field is a single key/value pair attached to a structured log entry.
type Field struct {
	Key   string
	Value any
}

// Logger emits JSON-structured log lines.
type Logger struct {
	mu sync.Mutex
}

// New returns a Logger writing to stdout.
func New() *Logger {
	return &Logger{}
}

// Info logs an informational entry with the given fields.
func (l *Logger) Info(msg string, fields ...Field) {
	l.emit("info", msg, fields)
}

// Warn logs a warning entry with the given fields.
func (l *Logger) Warn(msg string, fields ...Field) {
	l.emit("warn", msg, fields)
}

// Error logs an error entry with the given fields.
func (l *Logger) Error(msg string, fields ...Field) {
	l.emit("error", msg, fields)
}

func (l *Logger) emit(level, msg string, fields []Field) {
	entry := map[string]any{
		"level": level,
		"msg":   msg,
		"ts":    time.Now().UTC().Format(time.RFC3339Nano),
	}
	for _, f := range fields {
		entry[f.Key] = f.Value
	}
	b, err := json.Marshal(entry)
	if err != nil {
		log.Printf("logging marshal error: %v", err)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = os.Stdout.Write(append(b, '\n'))
}

// Str builds a string field.
func Str(key, value string) Field { return Field{Key: key, Value: value} }

// Int builds an int field.
func Int(key string, value int) Field { return Field{Key: key, Value: value} }

// Dur builds a duration field serialized as milliseconds.
func Dur(key string, value time.Duration) Field { return Field{Key: key, Value: value.Milliseconds()} }
