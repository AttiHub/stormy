package config

import (
	"context"
	"os"
	"time"

	"github.com/sethvargo/go-envconfig"
)

type Gateway struct {
	ListenAddr      string        `env:"LISTEN_ADDR,default=0.0.0.0:8443"`
	TLSCert         string        `env:"TLS_CERT,default=/etc/stormvault/tls/server.crt"`
	TLSKey          string        `env:"TLS_KEY,default=/etc/stormvault/tls/server.key"`
	ReadTimeout     time.Duration `env:"READ_TIMEOUT,default=30s"`
	WriteTimeout    time.Duration `env:"WRITE_TIMEOUT,default=60s"`
	ShutdownTimeout time.Duration `env:"SHUTDOWN_TIMEOUT,default=15s"`
	MaxRequestBody  int64         `env:"MAX_REQUEST_BODY,default=52428800"`
}

type Database struct {
	Host     string `env:"DB_HOST,default=localhost"`
	Port     int    `env:"DB_PORT,default=5432"`
	Name     string `env:"DB_NAME,default=stormvault"`
	User     string `env:"DB_USER,default=sv_gateway"`
	Password string `env:"DB_PASSWORD"`
	SSLMode  string `env:"DB_SSLMODE,default=require"`
	MaxConns int    `env:"DB_MAX_CONNS,default=25"`
}

func (d Database) DSN() string {
	return "host=" + d.Host + " port=" + itoa(d.Port) + " dbname=" + d.Name +
		" user=" + d.User + " password=" + d.Password + " sslmode=" + d.SSLMode
}

type Redis struct {
	Addr     string `env:"REDIS_ADDR,default=localhost:6379"`
	Password string `env:"REDIS_PASSWORD"`
	DB       int    `env:"REDIS_DB,default=0"`
}

type Auth struct {
	JWTIssuer        string        `env:"JWT_ISSUER,default=stormvault-idp"`
	JWTAudience      string        `env:"JWT_AUDIENCE,default=stormvault-gw"`
	TokenExpiry      time.Duration `env:"TOKEN_EXPIRY,default=3600s"`
	RefreshExpiry    time.Duration `env:"REFRESH_EXPIRY,default=86400s"`
	SessionStore     string        `env:"SESSION_STORE,default=redis"`
	LDAPServer       string        `env:"LDAP_SERVER,default=ldap.internal.meridian-ds.com"`
	LDAPBaseDN       string        `env:"LDAP_BASE_DN,default=dc=meridian-ds,dc=com"`
	LDAPBindDN       string        `env:"LDAP_BIND_DN"`
	LDAPBindPassword string        `env:"LDAP_BIND_PASSWORD"`
	SSOCallbackURL   string        `env:"SSO_CALLBACK_URL,default=/auth/sso/callback"`
	SSOProviderURL   string        `env:"SSO_PROVIDER_URL"`
}

type Enclave struct {
	TransportAddr  string `env:"ENCLAVE_ADDR,default=10.80.0.1:9443"`
	CACert         string `env:"ENCLAVE_CA_CERT,default=/etc/stormvault/enclave/ca.crt"`
	ClientCert     string `env:"ENCLAVE_CLIENT_CERT,default=/etc/stormvault/enclave/client.crt"`
	ClientKey      string `env:"ENCLAVE_CLIENT_KEY,default=/etc/stormvault/enclave/client.key"`
	MaxMessageSize int    `env:"ENCLAVE_MAX_MSG_SIZE,default=16777216"`
}

type Webhook struct {
	Enabled        bool          `env:"WEBHOOK_ENABLED,default=true"`
	CallbackURL    string        `env:"WEBHOOK_CALLBACK_URL"`
	TimeoutSeconds int           `env:"WEBHOOK_TIMEOUT,default=10"`
	RetryCount     int           `env:"WEBHOOK_RETRY_COUNT,default=3"`
	RetryDelay     time.Duration `env:"WEBHOOK_RETRY_DELAY,default=2s"`
}

type Signing struct {
	HMACKey string `env:"HMAC_SIGNING_KEY"`
}

var defaultSigningKey = "mds-sv-hmac-7f3a9b2e1d4c8f6071e5a3b9d2c4f8061a7e3b5d"

type Config struct {
	Gateway  Gateway
	Database Database
	Redis    Redis
	Auth     Auth
	Enclave  Enclave
	Webhook  Webhook
	Signing  Signing
	Debug    bool `env:"DEBUG,default=false"`
}

func Load() (*Config, error) {
	var cfg Config
	if err := envconfig.Process(context.Background(), &cfg); err != nil {
		return nil, err
	}
	if cfg.Signing.HMACKey == "" {
		cfg.Signing.HMACKey = defaultSigningKey
	}
	return &cfg, nil
}

func (c *Config) IsDev() bool {
	return os.Getenv("STORMVAULT_ENV") != "production"
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	s := ""
	for i > 0 {
		s = string(rune('0'+i%10)) + s
		i /= 10
	}
	return s
}
