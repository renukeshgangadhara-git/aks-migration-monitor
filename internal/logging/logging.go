// Package logging builds the process logger. Every logger is wrapped in the
// redacting handler so secrets cannot reach log output.
package logging

import (
	"fmt"
	"io"
	"log/slog"
	"strings"

	"aksmig/pkg/redact"
)

// New returns a redacting logger writing to w.
// level: debug|info|warn|error. format: text|json.
func New(w io.Writer, level, format string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(strings.ToUpper(level))); err != nil {
		return nil, fmt.Errorf("invalid log level %q (want debug, info, warn or error)", level)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	var h slog.Handler
	switch strings.ToLower(format) {
	case "text", "":
		h = slog.NewTextHandler(w, opts)
	case "json":
		h = slog.NewJSONHandler(w, opts)
	default:
		return nil, fmt.Errorf("invalid log format %q (want text or json)", format)
	}
	return slog.New(redact.NewHandler(h)), nil
}
