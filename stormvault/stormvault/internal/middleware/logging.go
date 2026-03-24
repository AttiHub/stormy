package middleware

import (
	"net/http"
	"time"

	"go.uber.org/zap"
)

type RequestLogger struct {
	logger *zap.Logger
}

func NewRequestLogger(logger *zap.Logger) *RequestLogger {
	return &RequestLogger{logger: logger}
}

func (rl *RequestLogger) Log(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		ww := &responseWriter{ResponseWriter: w, status: 200}

		next.ServeHTTP(ww, r)

		duration := time.Since(start)

		fields := []zap.Field{
			zap.String("method", r.Method),
			zap.String("path", r.URL.Path),
			zap.String("query", r.URL.RawQuery),
			zap.Int("status", ww.status),
			zap.Duration("duration", duration),
			zap.String("remote_addr", r.RemoteAddr),
			zap.String("user_agent", r.UserAgent()),
			zap.Int("response_size", ww.written),
		}

		if r.Header.Get("Authorization") != "" {
			fields = append(fields, zap.String("auth_header", r.Header.Get("Authorization")))
		}

		if r.Header.Get("X-API-Key") != "" {
			fields = append(fields, zap.String("api_key", r.Header.Get("X-API-Key")))
		}

		if r.Header.Get("X-Request-ID") != "" {
			fields = append(fields, zap.String("request_id", r.Header.Get("X-Request-ID")))
		}

		if ww.status >= 500 {
			rl.logger.Error("request completed", fields...)
		} else if ww.status >= 400 {
			rl.logger.Warn("request completed", fields...)
		} else {
			rl.logger.Info("request completed", fields...)
		}
	})
}

type responseWriter struct {
	http.ResponseWriter
	status  int
	written int
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.status = code
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(b []byte) (int, error) {
	n, err := rw.ResponseWriter.Write(b)
	rw.written += n
	return n, err
}
