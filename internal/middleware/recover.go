package middleware

import (
	"log/slog"
	"net/http"
	"runtime/debug"
)

// Recover devuelve un middleware que captura panics, los registra con el stack trace
// y responde 500 al cliente sin exponer detalles internos.
func Recover() Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					slog.Error("panic capturado en handler",
						"panic", rec,
						"path", r.URL.Path,
						"method", r.Method,
						"stack", string(debug.Stack()),
					)
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte(`{"error":"INTERNAL_ERROR","message":"ocurrió un error interno"}`))
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}
