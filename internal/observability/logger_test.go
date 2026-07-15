package observability

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestPrettyHandlerProducesCompactReadableLine(t *testing.T) {
	var output bytes.Buffer
	handler := NewPrettyHandler(&output, "auth", slog.LevelInfo, false)
	record := slog.NewRecord(time.Date(2026, 7, 14, 19, 1, 2, 345000000, time.UTC), slog.LevelInfo, "gRPC request", 0)
	record.Add("method", "/auth.v1.AuthService/GetJWKS", "code", "OK", "duration_ms", 0)
	if err := handler.Handle(context.Background(), record); err != nil {
		t.Fatal(err)
	}
	line := output.String()
	for _, expected := range []string{"19:01:02.345", "INFO", "[auth]", "gRPC request", "code=OK"} {
		if !strings.Contains(line, expected) {
			t.Fatalf("missing %q in %q", expected, line)
		}
	}
}
