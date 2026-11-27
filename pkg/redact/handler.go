package redact

import (
	"context"
	"fmt"
	"log/slog"
)

// Handler wraps an slog.Handler and redacts the message and every attribute
// before passing the record on. Use it for every logger in aksmig.
type Handler struct {
	inner slog.Handler
}

// NewHandler returns a redacting wrapper around inner.
func NewHandler(inner slog.Handler) *Handler {
	return &Handler{inner: inner}
}

func (h *Handler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *Handler) Handle(ctx context.Context, r slog.Record) error {
	nr := slog.NewRecord(r.Time, r.Level, String(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		nr.AddAttrs(Attr(a))
		return true
	})
	return h.inner.Handle(ctx, nr)
}

func (h *Handler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		out[i] = Attr(a)
	}
	return &Handler{inner: h.inner.WithAttrs(out)}
}

func (h *Handler) WithGroup(name string) slog.Handler {
	return &Handler{inner: h.inner.WithGroup(name)}
}

// Attr returns a redacted copy of a.
func Attr(a slog.Attr) slog.Attr {
	v := a.Value.Resolve()
	if v.Kind() != slog.KindGroup && IsSensitiveKey(a.Key) {
		return slog.String(a.Key, Placeholder)
	}
	switch v.Kind() {
	case slog.KindString:
		return slog.String(a.Key, String(v.String()))
	case slog.KindGroup:
		group := v.Group()
		out := make([]slog.Attr, len(group))
		for i, g := range group {
			out[i] = Attr(g)
		}
		return slog.Attr{Key: a.Key, Value: slog.GroupValue(out...)}
	case slog.KindAny:
		return slog.Attr{Key: a.Key, Value: anyValue(v.Any())}
	default:
		return slog.Attr{Key: a.Key, Value: v}
	}
}

func anyValue(x any) slog.Value {
	switch t := x.(type) {
	case nil:
		return slog.AnyValue(nil)
	case error:
		return slog.StringValue(String(t.Error()))
	case map[string]any:
		c := DeepCopy(t).(map[string]any)
		Object(c)
		return slog.AnyValue(c)
	case []any:
		c := DeepCopy(t).([]any)
		wrapper := map[string]any{"items": c}
		Object(wrapper)
		return slog.AnyValue(wrapper["items"])
	case fmt.Stringer:
		return slog.StringValue(String(t.String()))
	default:
		// Unknown types are flattened to text so nothing escapes the scrubber.
		return slog.StringValue(String(fmt.Sprintf("%+v", t)))
	}
}
