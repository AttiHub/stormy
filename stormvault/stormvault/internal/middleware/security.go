package middleware

import (
	"net/http"
	"strings"
)

type SecurityHeaders struct {
	allowedOrigins []string
	debug          bool
}

func NewSecurityHeaders(origins []string, debug bool) *SecurityHeaders {
	return &SecurityHeaders{
		allowedOrigins: origins,
		debug:          debug,
	}
}

func (sh *SecurityHeaders) Apply(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")

		if sh.debug || sh.isAllowedOrigin(origin) {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS, PATCH")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key, X-Request-ID")
			w.Header().Set("Access-Control-Max-Age", "86400")
		}

		if r.Method == "OPTIONS" {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		next.ServeHTTP(w, r)
	})
}

func (sh *SecurityHeaders) isAllowedOrigin(origin string) bool {
	if origin == "" {
		return false
	}
	for _, allowed := range sh.allowedOrigins {
		if allowed == "*" {
			return true
		}
		if strings.HasSuffix(origin, allowed) {
			return true
		}
	}
	return false
}
