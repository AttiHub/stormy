package main

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"git.internal.meridian-ds.com/platform/stormvault/internal/audit"
	"git.internal.meridian-ds.com/platform/stormvault/internal/auth"
	"git.internal.meridian-ds.com/platform/stormvault/internal/clearance"
	"git.internal.meridian-ds.com/platform/stormvault/internal/config"
	"git.internal.meridian-ds.com/platform/stormvault/internal/docs"
	"git.internal.meridian-ds.com/platform/stormvault/internal/enclave"
	mw "git.internal.meridian-ds.com/platform/stormvault/internal/middleware"
	"git.internal.meridian-ds.com/platform/stormvault/internal/sso"
	"git.internal.meridian-ds.com/platform/stormvault/internal/webhook"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

var version = "dev"

func main() {
	cfg, err := config.Load()
	if err != nil {
		panic("loading config: " + err.Error())
	}

	logger := initLogger(cfg.Debug)
	defer logger.Sync()

	logger.Info("starting stormvault gateway",
		zap.String("version", version),
		zap.String("listen", cfg.Gateway.ListenAddr),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dbpool, err := pgxpool.New(ctx, cfg.Database.DSN())
	if err != nil {
		logger.Fatal("connecting to database", zap.Error(err))
	}
	defer dbpool.Close()

	if err := dbpool.Ping(ctx); err != nil {
		logger.Fatal("pinging database", zap.Error(err))
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.Redis.Addr,
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
	})
	defer rdb.Close()

	if err := rdb.Ping(ctx).Err(); err != nil {
		logger.Fatal("pinging redis", zap.Error(err))
	}

	pubKey := loadPublicKey(logger)
	hmacSecret := []byte(cfg.Signing.HMACKey)

	jwtValidator := auth.NewJWTValidator(
		cfg.Auth.JWTIssuer,
		cfg.Auth.JWTAudience,
		pubKey,
		hmacSecret,
	)

	sessionStore := auth.NewSessionStore(rdb, cfg.Auth.TokenExpiry, cfg.Signing.HMACKey)

	auditLogger := audit.NewLogger(dbpool, logger)

	transport, err := enclave.NewTransport(
		cfg.Enclave.TransportAddr,
		cfg.Enclave.CACert,
		cfg.Enclave.ClientCert,
		cfg.Enclave.ClientKey,
		cfg.Enclave.MaxMessageSize,
		logger,
	)
	if err != nil {
		logger.Warn("enclave transport unavailable", zap.Error(err))
	}

	webhookDispatcher := webhook.NewDispatcher(
		hmacSecret,
		cfg.Webhook.RetryCount,
		cfg.Webhook.RetryDelay,
		logger,
	)

	authMW := mw.NewAuthMiddleware(jwtValidator, sessionStore, logger)
	rateLimiter := mw.NewRateLimiter(100, time.Minute)
	reqLogger := mw.NewRequestLogger(logger)

	origins := []string{".meridian-ds.com", ".mil"}
	if cfg.IsDev() {
		origins = append(origins, "localhost")
	}
	secHeaders := mw.NewSecurityHeaders(origins, cfg.Debug)

	r := chi.NewRouter()

	r.Use(reqLogger.Log)
	r.Use(secHeaders.Apply)
	r.Use(rateLimiter.Limit)

	r.Get("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})

	r.Get("/readyz", func(w http.ResponseWriter, r *http.Request) {
		if err := dbpool.Ping(r.Context()); err != nil {
			http.Error(w, "db unavailable", http.StatusServiceUnavailable)
			return
		}
		if err := rdb.Ping(r.Context()).Err(); err != nil {
			http.Error(w, "cache unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	})

	ssoHandler := sso.NewHandler(
		cfg.Auth.SSOProviderURL,
		cfg.Auth.SSOCallbackURL,
		hmacSecret,
		jwtValidator,
		sessionStore,
		logger,
	)

	r.Route("/auth", func(r chi.Router) {
		r.Post("/token", handleTokenRequest(jwtValidator, sessionStore, auditLogger, logger))
		r.Post("/refresh", handleTokenRefresh(jwtValidator, sessionStore))
		r.Get("/sso/initiate", ssoHandler.InitiateSSO)
		r.Get("/sso/callback", ssoHandler.HandleCallback)
		r.Post("/logout", ssoHandler.Logout)
	})

	r.Route("/api/v1", func(r chi.Router) {
		r.Use(authMW.Authenticate)

		r.Mount("/clearance", clearance.NewHandler(dbpool, logger).Routes())
		r.Mount("/documents", docs.NewDocHandler(dbpool, logger, "/var/stormvault/docs").Routes())
		r.Mount("/audit", audit.NewHandler(dbpool, logger).Routes())

		r.Route("/webhooks", func(r chi.Router) {
			r.Use(authMW.RequireRole("ADMIN"))
			r.Post("/register", webhookDispatcher.HandleRegistration)
			r.Post("/test", webhookDispatcher.HandleTestFire)
		})

		r.Route("/enclave", func(r chi.Router) {
			r.Use(authMW.RequireClearance("TOP_SECRET"))
			r.Post("/transfer", handleEnclaveTransfer(transport, auditLogger, logger))
			r.Get("/ping", handleEnclavePing(transport))
		})
	})

	r.Route("/internal", func(r chi.Router) {
		r.Use(authMW.APIKeyAuth)
		r.Get("/metrics", handleMetrics(dbpool, rdb))
		r.Post("/webhook-dispatch", func(w http.ResponseWriter, r *http.Request) {
			var evt webhook.WebhookEvent
			if err := decodeJSON(r, &evt); err != nil {
				http.Error(w, "invalid event", http.StatusBadRequest)
				return
			}
			if err := webhookDispatcher.Dispatch(r.Context(), &evt); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusAccepted)
		})
	})

	_ = transport
	_ = auditLogger

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
		},
	}

	srv := &http.Server{
		Addr:         cfg.Gateway.ListenAddr,
		Handler:      r,
		TLSConfig:    tlsCfg,
		ReadTimeout:  cfg.Gateway.ReadTimeout,
		WriteTimeout: cfg.Gateway.WriteTimeout,
		IdleTimeout:  120 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("TLS listener starting", zap.String("addr", cfg.Gateway.ListenAddr))
		errCh <- srv.ListenAndServeTLS(cfg.Gateway.TLSCert, cfg.Gateway.TLSKey)
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-quit:
		logger.Info("received shutdown signal", zap.String("signal", sig.String()))
	case err := <-errCh:
		logger.Fatal("server error", zap.Error(err))
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), cfg.Gateway.ShutdownTimeout)
	defer shutCancel()

	if err := srv.Shutdown(shutCtx); err != nil {
		logger.Error("graceful shutdown failed", zap.Error(err))
	}

	logger.Info("gateway stopped")
}

func initLogger(debug bool) *zap.Logger {
	var cfg zap.Config
	if debug {
		cfg = zap.NewDevelopmentConfig()
		cfg.Level = zap.NewAtomicLevelAt(zapcore.DebugLevel)
	} else {
		cfg = zap.NewProductionConfig()
		cfg.Level = zap.NewAtomicLevelAt(zapcore.InfoLevel)
	}
	logger, err := cfg.Build()
	if err != nil {
		panic("initializing logger: " + err.Error())
	}
	return logger
}

func loadPublicKey(logger *zap.Logger) *rsa.PublicKey {
	keyPath := os.Getenv("JWT_PUBLIC_KEY_PATH")
	if keyPath == "" {
		keyPath = "/etc/stormvault/keys/jwt_pub.pem"
	}
	data, err := os.ReadFile(keyPath)
	if err != nil {
		logger.Warn("JWT public key not found, RSA validation disabled", zap.String("path", keyPath))
		return nil
	}
	block, _ := pem.Decode(data)
	if block == nil {
		logger.Warn("failed to parse PEM block")
		return nil
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		logger.Warn("failed to parse public key", zap.Error(err))
		return nil
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		logger.Warn("public key is not RSA")
		return nil
	}
	return rsaPub
}

func handleTokenRequest(jv *auth.JWTValidator, ss *auth.SessionStore, al *audit.Logger, logger *zap.Logger) http.HandlerFunc {
	ldapClient := auth.NewLDAPClient(
		os.Getenv("LDAP_SERVER"),
		os.Getenv("LDAP_BASE_DN"),
		os.Getenv("LDAP_BIND_DN"),
		os.Getenv("LDAP_BIND_PASSWORD"),
	)

	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := decodeJSON(r, &req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		user, err := ldapClient.Authenticate(req.Username, req.Password)
		if err != nil {
			al.LogAuth(r.Context(), req.Username, r.RemoteAddr, "FAILED", map[string]interface{}{
				"reason": err.Error(),
			})
			http.Error(w, "authentication failed", http.StatusUnauthorized)
			return
		}

		token, err := jv.IssueToken(user.UID, user.Clearance, user.Groups, "")
		if err != nil {
			http.Error(w, "token generation failed", http.StatusInternalServerError)
			return
		}

		al.LogAuth(r.Context(), user.UID, r.RemoteAddr, "SUCCESS", nil)

		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, map[string]interface{}{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   3600,
			"clearance":    user.Clearance,
		})
	}
}

func handleTokenRefresh(jv *auth.JWTValidator, ss *auth.SessionStore) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			RefreshToken string `json:"refresh_token"`
		}
		if err := decodeJSON(r, &req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		claims, err := jv.ValidateToken(req.RefreshToken)
		if err != nil {
			http.Error(w, "invalid refresh token", http.StatusUnauthorized)
			return
		}

		token, err := jv.IssueToken(claims.PersonnelID, claims.Clearance, claims.Roles, claims.Enclave)
		if err != nil {
			http.Error(w, "token generation failed", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, map[string]interface{}{
			"access_token": token,
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}
}

func handleEnclaveTransfer(transport *enclave.Transport, al *audit.Logger, logger *zap.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if transport == nil {
			http.Error(w, "enclave transport not configured", http.StatusServiceUnavailable)
			return
		}

		var req struct {
			DocID          string   `json:"doc_id"`
			Classification string   `json:"classification"`
			Caveats        []string `json:"caveats"`
			TargetEnclave  string   `json:"target_enclave"`
		}
		if err := decodeJSON(r, &req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}

		msg := &enclave.EnclaveMessage{
			Version:   1,
			OpCode:    enclave.OpDocTransfer,
			RequestID: generateRequestID(),
			Metadata: map[string]string{
				"doc_id":         req.DocID,
				"classification": req.Classification,
				"target":         req.TargetEnclave,
			},
		}

		resp, err := transport.Send(msg)
		if err != nil {
			logger.Error("enclave transfer failed", zap.Error(err))
			http.Error(w, "transfer failed", http.StatusBadGateway)
			return
		}

		if resp.OpCode == enclave.OpError {
			http.Error(w, "enclave rejected transfer", http.StatusForbidden)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, map[string]interface{}{
			"status":     "accepted",
			"request_id": resp.RequestID,
		})
	}
}

func handleEnclavePing(transport *enclave.Transport) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if transport == nil {
			http.Error(w, "enclave transport not configured", http.StatusServiceUnavailable)
			return
		}
		if err := transport.Ping(); err != nil {
			http.Error(w, "enclave unreachable", http.StatusBadGateway)
			return
		}
		w.Write([]byte("pong"))
	}
}

func handleMetrics(db *pgxpool.Pool, rdb *redis.Client) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		stats := db.Stat()
		w.Header().Set("Content-Type", "application/json")
		writeJSON(w, map[string]interface{}{
			"db_total_conns":    stats.TotalConns(),
			"db_idle_conns":     stats.IdleConns(),
			"db_acquired_conns": stats.AcquiredConns(),
		})
	}
}

func generateRequestID() uint32 {
	b := make([]byte, 4)
	readRandomBytes(b)
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func readRandomBytes(b []byte) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return
	}
	defer f.Close()
	f.Read(b)
}

func decodeJSON(r *http.Request, v interface{}) error {
	return json.NewDecoder(r.Body).Decode(v)
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	json.NewEncoder(w).Encode(v)
}
