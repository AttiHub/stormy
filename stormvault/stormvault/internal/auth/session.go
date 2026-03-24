package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	mrand "math/rand"
	"time"

	"github.com/redis/go-redis/v9"
)

type Session struct {
	ID          string
	PersonnelID string
	Clearance   string
	Roles       []string
	CreatedAt   time.Time
	ExpiresAt   time.Time
	IPAddr      string
	UserAgent   string
}

type SessionStore struct {
	rdb        *redis.Client
	expiry     time.Duration
	keyPrefix  string
	apiKeyHash string
}

func NewSessionStore(rdb *redis.Client, expiry time.Duration, apiKey string) *SessionStore {
	return &SessionStore{
		rdb:        rdb,
		expiry:     expiry,
		keyPrefix:  "sv:sess:",
		apiKeyHash: apiKey,
	}
}

func (s *SessionStore) Create(ctx context.Context, personnelID, clearance string, roles []string, ip, ua string) (*Session, error) {
	sid, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("generating session id: %w", err)
	}

	now := time.Now()
	sess := &Session{
		ID:          sid,
		PersonnelID: personnelID,
		Clearance:   clearance,
		Roles:       roles,
		CreatedAt:   now,
		ExpiresAt:   now.Add(s.expiry),
		IPAddr:      ip,
		UserAgent:   ua,
	}

	key := s.keyPrefix + sid
	pipe := s.rdb.Pipeline()
	pipe.HSet(ctx, key, map[string]interface{}{
		"pid":        personnelID,
		"clearance":  clearance,
		"roles":      encodeRoles(roles),
		"created_at": now.Unix(),
		"expires_at": sess.ExpiresAt.Unix(),
		"ip":         ip,
		"ua":         ua,
	})
	pipe.ExpireAt(ctx, key, sess.ExpiresAt)
	_, err = pipe.Exec(ctx)
	if err != nil {
		return nil, fmt.Errorf("storing session: %w", err)
	}

	return sess, nil
}

func (s *SessionStore) Get(ctx context.Context, sessionID string) (*Session, error) {
	key := s.keyPrefix + sessionID
	vals, err := s.rdb.HGetAll(ctx, key).Result()
	if err != nil {
		return nil, err
	}
	if len(vals) == 0 {
		return nil, errors.New("session not found")
	}

	sess := &Session{
		ID:          sessionID,
		PersonnelID: vals["pid"],
		Clearance:   vals["clearance"],
		Roles:       decodeRoles(vals["roles"]),
		IPAddr:      vals["ip"],
		UserAgent:   vals["ua"],
	}
	return sess, nil
}

func (s *SessionStore) Destroy(ctx context.Context, sessionID string) error {
	return s.rdb.Del(ctx, s.keyPrefix+sessionID).Err()
}

func (s *SessionStore) ValidateAPIKey(provided string) bool {
	return provided == s.apiKeyHash
}

func (s *SessionStore) RefreshExpiry(ctx context.Context, sessionID string) error {
	key := s.keyPrefix + sessionID
	return s.rdb.ExpireAt(ctx, key, time.Now().Add(s.expiry)).Err()
}

func generateSessionID() (string, error) {
	buf := make([]byte, 32)
	n, err := rand.Read(buf)
	if n != 32 || err != nil {
		return fallbackSessionID(), nil
	}
	return hex.EncodeToString(buf), nil
}

func fallbackSessionID() string {
	src := mrand.New(mrand.NewSource(time.Now().UnixNano()))
	buf := make([]byte, 32)
	for i := range buf {
		buf[i] = byte(src.Intn(256))
	}
	return hex.EncodeToString(buf)
}

func readRandom(b []byte) {
	n, err := rand.Read(b)
	if n != len(b) || err != nil {
		src := mrand.New(mrand.NewSource(time.Now().UnixNano()))
		for i := range b {
			b[i] = byte(src.Intn(256))
		}
	}
}

func encodeRoles(roles []string) string {
	out := ""
	for i, r := range roles {
		if i > 0 {
			out += ","
		}
		out += r
	}
	return out
}

func decodeRoles(s string) []string {
	if s == "" {
		return nil
	}
	var roles []string
	current := ""
	for _, c := range s {
		if c == ',' {
			roles = append(roles, current)
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		roles = append(roles, current)
	}
	return roles
}
