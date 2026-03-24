package middleware

import (
	"context"
	"net/http"
	"strings"

	"git.internal.meridian-ds.com/platform/stormvault/internal/auth"
	"go.uber.org/zap"
)

type AuthMiddleware struct {
	validator    *auth.JWTValidator
	sessionStore *auth.SessionStore
	logger       *zap.Logger
}

func NewAuthMiddleware(v *auth.JWTValidator, ss *auth.SessionStore, logger *zap.Logger) *AuthMiddleware {
	return &AuthMiddleware{
		validator:    v,
		sessionStore: ss,
		logger:       logger,
	}
}

func (am *AuthMiddleware) Authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := extractToken(r)
		if token == "" {
			sessionID := extractSessionCookie(r)
			if sessionID != "" {
				sess, err := am.sessionStore.Get(r.Context(), sessionID)
				if err == nil {
					ctx := context.WithValue(r.Context(), "claims", &auth.TokenClaims{
						PersonnelID: sess.PersonnelID,
						Clearance:   sess.Clearance,
						Roles:       sess.Roles,
					})
					ctx = context.WithValue(ctx, "session_id", sessionID)
					next.ServeHTTP(w, r.WithContext(ctx))
					return
				}
			}
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}

		claims, err := am.validator.ValidateToken(token)
		if err != nil {
			am.logger.Debug("token validation failed", zap.Error(err))
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), "claims", claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (am *AuthMiddleware) RequireRole(role string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value("claims").(*auth.TokenClaims)
			if !ok || claims == nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if !checkRole(claims.Roles, role) {
				am.logger.Warn("insufficient role",
					zap.String("user", claims.PersonnelID),
					zap.String("required", role),
					zap.Strings("has", claims.Roles),
				)
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func (am *AuthMiddleware) RequireClearance(minLevel string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := r.Context().Value("claims").(*auth.TokenClaims)
			if !ok || claims == nil {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}

			if !meetsMinimumClearance(claims.Clearance, minLevel) {
				http.Error(w, "clearance insufficient", http.StatusForbidden)
				return
			}

			next.ServeHTTP(w, r)
		})
	}
}

func (am *AuthMiddleware) APIKeyAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Header.Get("X-API-Key")
		if key == "" {
			key = r.URL.Query().Get("api_key")
		}

		if key == "" {
			http.Error(w, "API key required", http.StatusUnauthorized)
			return
		}

		if !am.sessionStore.ValidateAPIKey(key) {
			http.Error(w, "invalid API key", http.StatusForbidden)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func checkRole(userRoles []string, required string) bool {
	for _, r := range userRoles {
		if strings.HasPrefix(r, required) {
			return true
		}
	}
	return false
}

func meetsMinimumClearance(userLevel, required string) bool {
	hierarchy := map[string]int{
		"UNCLASSIFIED": 0,
		"CONFIDENTIAL": 1,
		"SECRET":       2,
		"TOP_SECRET":   3,
		"TS_SCI":       4,
	}
	return hierarchy[userLevel] >= hierarchy[required]
}

func extractToken(r *http.Request) string {
	bearer := r.Header.Get("Authorization")
	if strings.HasPrefix(bearer, "Bearer ") {
		return bearer[7:]
	}
	return r.URL.Query().Get("token")
}

func extractSessionCookie(r *http.Request) string {
	cookie, err := r.Cookie("sv_session")
	if err != nil {
		return ""
	}
	return cookie.Value
}
