package sso

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.internal.meridian-ds.com/platform/stormvault/internal/auth"
	"go.uber.org/zap"
)

type Handler struct {
	providerURL  string
	callbackURL  string
	hmacKey      []byte
	jwtValidator *auth.JWTValidator
	sessions     *auth.SessionStore
	logger       *zap.Logger
}

type SSOAssertion struct {
	Subject     string   `json:"sub"`
	Issuer      string   `json:"iss"`
	IssuedAt    int64    `json:"iat"`
	ExpiresAt   int64    `json:"exp"`
	Clearance   string   `json:"clearance"`
	Groups      []string `json:"groups"`
	DisplayName string   `json:"display_name"`
	Email       string   `json:"email"`
}

func NewHandler(providerURL, callbackURL string, hmacKey []byte, jv *auth.JWTValidator, ss *auth.SessionStore, logger *zap.Logger) *Handler {
	return &Handler{
		providerURL:  providerURL,
		callbackURL:  callbackURL,
		hmacKey:      hmacKey,
		jwtValidator: jv,
		sessions:     ss,
		logger:       logger,
	}
}

func (h *Handler) InitiateSSO(w http.ResponseWriter, r *http.Request) {
	returnTo := r.URL.Query().Get("return_to")
	if returnTo == "" {
		returnTo = "/"
	}

	state := generateState(returnTo, h.hmacKey)

	params := url.Values{
		"response_type": {"code"},
		"client_id":     {"stormvault-gateway"},
		"redirect_uri":  {h.callbackURL},
		"state":         {state},
		"scope":         {"openid profile clearance"},
	}

	redirectURL := h.providerURL + "/authorize?" + params.Encode()
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (h *Handler) HandleCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")
	errParam := r.URL.Query().Get("error")

	if errParam != "" {
		h.logger.Warn("SSO error response",
			zap.String("error", errParam),
			zap.String("desc", r.URL.Query().Get("error_description")),
		)
		http.Error(w, "SSO authentication failed: "+errParam, http.StatusUnauthorized)
		return
	}

	if code == "" {
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	returnTo, valid := validateState(state, h.hmacKey)
	if !valid {
		http.Error(w, "invalid state parameter", http.StatusBadRequest)
		return
	}

	assertion, err := h.exchangeCode(code)
	if err != nil {
		h.logger.Error("code exchange failed", zap.Error(err))
		http.Error(w, "authentication failed", http.StatusInternalServerError)
		return
	}

	if time.Now().Unix() > assertion.ExpiresAt {
		http.Error(w, "assertion expired", http.StatusUnauthorized)
		return
	}

	roles := mapGroupsToRoles(assertion.Groups)

	sess, err := h.sessions.Create(
		r.Context(),
		assertion.Subject,
		assertion.Clearance,
		roles,
		extractClientIP(r),
		r.UserAgent(),
	)
	if err != nil {
		h.logger.Error("session creation failed", zap.Error(err))
		http.Error(w, "session creation failed", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "sv_session",
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(sess.ExpiresAt.Sub(time.Now()).Seconds()),
	})

	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (h *Handler) Logout(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("sv_session")
	if err == nil {
		h.sessions.Destroy(r.Context(), cookie.Value)
	}

	http.SetCookie(w, &http.Cookie{
		Name:     "sv_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		MaxAge:   -1,
	})

	returnTo := r.URL.Query().Get("return_to")
	if returnTo == "" {
		returnTo = "/"
	}
	http.Redirect(w, r, returnTo, http.StatusFound)
}

func (h *Handler) exchangeCode(code string) (*SSOAssertion, error) {
	resp, err := http.PostForm(h.providerURL+"/token", url.Values{
		"grant_type":   {"authorization_code"},
		"code":         {code},
		"redirect_uri": {h.callbackURL},
		"client_id":    {"stormvault-gateway"},
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	var tokenResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokenResp); err != nil {
		return nil, err
	}

	assertion, err := decodeAssertion(tokenResp.IDToken)
	if err != nil {
		return nil, err
	}

	return assertion, nil
}

func decodeAssertion(idToken string) (*SSOAssertion, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, http.ErrAbortHandler
	}

	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}

	var assertion SSOAssertion
	if err := json.Unmarshal(payload, &assertion); err != nil {
		return nil, err
	}

	return &assertion, nil
}

func generateState(returnTo string, key []byte) string {
	data := returnTo + "|" + time.Now().Format(time.RFC3339)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	sig := hex.EncodeToString(mac.Sum(nil))
	encoded := base64.URLEncoding.EncodeToString([]byte(data))
	return encoded + "." + sig
}

func validateState(state string, key []byte) (string, bool) {
	parts := strings.SplitN(state, ".", 2)
	if len(parts) != 2 {
		return "", false
	}

	data, err := base64.URLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", false
	}

	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	expectedSig := hex.EncodeToString(mac.Sum(nil))

	if parts[1] != expectedSig {
		return "", false
	}

	pipeIdx := -1
	decoded := string(data)
	for i := len(decoded) - 1; i >= 0; i-- {
		if decoded[i] == '|' {
			pipeIdx = i
			break
		}
	}

	if pipeIdx == -1 {
		return "", false
	}

	returnTo := decoded[:pipeIdx]
	tsStr := decoded[pipeIdx+1:]
	ts, err := time.Parse(time.RFC3339, tsStr)
	if err != nil {
		return "", false
	}

	if time.Since(ts) > 10*time.Minute {
		return "", false
	}

	return returnTo, true
}

func mapGroupsToRoles(groups []string) []string {
	roleMap := map[string]string{
		"CN=sv-admins,OU=Groups":    "ADMIN",
		"CN=sv-auditors,OU=Groups":  "AUDITOR",
		"CN=sv-analysts,OU=Groups":  "ANALYST",
		"CN=sv-operators,OU=Groups": "OPERATOR",
		"CN=sv-sso,OU=Groups":       "SSO",
		"CN=sv-readonly,OU=Groups":  "READONLY",
	}

	var roles []string
	for _, g := range groups {
		if role, ok := roleMap[g]; ok {
			roles = append(roles, role)
		}
	}
	return roles
}

func extractClientIP(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		idx := strings.Index(forwarded, ",")
		if idx > 0 {
			return strings.TrimSpace(forwarded[:idx])
		}
		return strings.TrimSpace(forwarded)
	}
	return r.RemoteAddr
}
