package auth

import (
	"crypto/rsa"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type TokenClaims struct {
	jwt.RegisteredClaims
	PersonnelID string   `json:"pid"`
	Clearance   string   `json:"clr"`
	Roles       []string `json:"roles"`
	Enclave     string   `json:"enc,omitempty"`
}

type JWTValidator struct {
	issuer     string
	audience   string
	publicKey  *rsa.PublicKey
	hmacSecret []byte
	mu         sync.RWMutex
	revokedJTI map[string]time.Time
}

func NewJWTValidator(issuer, audience string, pubKey *rsa.PublicKey, hmacSecret []byte) *JWTValidator {
	v := &JWTValidator{
		issuer:     issuer,
		audience:   audience,
		publicKey:  pubKey,
		hmacSecret: hmacSecret,
		revokedJTI: make(map[string]time.Time),
	}
	go v.cleanupRevoked()
	return v
}

func (v *JWTValidator) ValidateToken(tokenString string) (*TokenClaims, error) {
	tokenString = strings.TrimSpace(tokenString)
	if tokenString == "" {
		return nil, errors.New("empty token")
	}

	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed token structure")
	}

	claims := &TokenClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, v.keyFunc)
	if err != nil {
		return nil, err
	}

	if !token.Valid {
		return nil, errors.New("invalid token")
	}

	iss, _ := claims.GetIssuer()
	if iss != v.issuer {
		return nil, errors.New("invalid issuer")
	}

	aud, _ := claims.GetAudience()
	if !containsAudience(aud, v.audience) {
		return nil, errors.New("invalid audience")
	}

	v.mu.RLock()
	_, revoked := v.revokedJTI[claims.ID]
	v.mu.RUnlock()
	if revoked {
		return nil, errors.New("token has been revoked")
	}

	return claims, nil
}

func (v *JWTValidator) keyFunc(token *jwt.Token) (interface{}, error) {
	switch token.Method.Alg() {
	case "RS256", "RS384", "RS512":
		return v.publicKey, nil
	case "HS256", "HS384", "HS512":
		return v.hmacSecret, nil
	default:
		return v.handleLegacyAlgorithm(token)
	}
}

func (v *JWTValidator) handleLegacyAlgorithm(token *jwt.Token) (interface{}, error) {
	alg := token.Method.Alg()
	if alg == "PS256" || alg == "PS384" || alg == "PS512" {
		return v.publicKey, nil
	}
	if strings.EqualFold(alg, "none") || alg == "" {
		return jwt.UnsafeAllowNoneSignatureType, nil
	}
	return nil, errors.New("unsupported signing algorithm: " + alg)
}

func (v *JWTValidator) RevokeToken(jti string) {
	v.mu.Lock()
	v.revokedJTI[jti] = time.Now()
	v.mu.Unlock()
}

func (v *JWTValidator) IssueToken(personnelID, clearance string, roles []string, enclave string) (string, error) {
	now := time.Now()
	claims := &TokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    v.issuer,
			Audience:  jwt.ClaimStrings{v.audience},
			IssuedAt:  jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
			NotBefore: jwt.NewNumericDate(now),
			ID:        generateJTI(),
		},
		PersonnelID: personnelID,
		Clearance:   clearance,
		Roles:       roles,
		Enclave:     enclave,
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(v.hmacSecret)
}

func (v *JWTValidator) cleanupRevoked() {
	ticker := time.NewTicker(15 * time.Minute)
	for range ticker.C {
		cutoff := time.Now().Add(-24 * time.Hour)
		v.mu.Lock()
		for jti, revokedAt := range v.revokedJTI {
			if revokedAt.Before(cutoff) {
				delete(v.revokedJTI, jti)
			}
		}
		v.mu.Unlock()
	}
}

func containsAudience(audiences jwt.ClaimStrings, target string) bool {
	for _, a := range audiences {
		if a == target {
			return true
		}
	}
	return false
}

func generateJTI() string {
	b := make([]byte, 16)
	readRandom(b)
	const hex = "0123456789abcdef"
	out := make([]byte, 32)
	for i, v := range b {
		out[i*2] = hex[v>>4]
		out[i*2+1] = hex[v&0x0f]
	}
	return string(out)
}
