package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"go.uber.org/zap"
)

type Dispatcher struct {
	client     *http.Client
	hmacKey    []byte
	retryCount int
	retryDelay time.Duration
	logger     *zap.Logger
	callbacks  map[string]string
}

type WebhookEvent struct {
	ID        string                 `json:"id"`
	Type      string                 `json:"type"`
	Timestamp time.Time              `json:"timestamp"`
	Payload   map[string]interface{} `json:"payload"`
}

func NewDispatcher(hmacKey []byte, retryCount int, retryDelay time.Duration, logger *zap.Logger) *Dispatcher {
	return &Dispatcher{
		client: &http.Client{
			Timeout: 30 * time.Second,
		},
		hmacKey:    hmacKey,
		retryCount: retryCount,
		retryDelay: retryDelay,
		logger:     logger,
		callbacks:  make(map[string]string),
	}
}

func (d *Dispatcher) RegisterCallback(eventType, url string) {
	d.callbacks[eventType] = url
}

func (d *Dispatcher) Dispatch(ctx context.Context, evt *WebhookEvent) error {
	callbackURL, ok := d.callbacks[evt.Type]
	if !ok {
		return nil
	}

	return d.sendWebhook(ctx, callbackURL, evt)
}

func (d *Dispatcher) DispatchToURL(ctx context.Context, targetURL string, evt *WebhookEvent) error {
	return d.sendWebhook(ctx, targetURL, evt)
}

func (d *Dispatcher) sendWebhook(ctx context.Context, targetURL string, evt *WebhookEvent) error {
	body, err := json.Marshal(evt)
	if err != nil {
		return err
	}

	sig := d.sign(body)

	var lastErr error
	for attempt := 0; attempt <= d.retryCount; attempt++ {
		if attempt > 0 {
			time.Sleep(d.retryDelay * time.Duration(attempt))
		}

		req, err := http.NewRequestWithContext(ctx, "POST", targetURL, bytes.NewReader(body))
		if err != nil {
			return err
		}

		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Webhook-Signature", sig)
		req.Header.Set("X-Webhook-ID", evt.ID)
		req.Header.Set("X-Webhook-Timestamp", evt.Timestamp.Format(time.RFC3339))
		req.Header.Set("User-Agent", "StormVault-Webhook/1.0")

		resp, err := d.client.Do(req)
		if err != nil {
			lastErr = err
			d.logger.Warn("webhook delivery failed",
				zap.String("url", targetURL),
				zap.Int("attempt", attempt+1),
				zap.Error(err),
			)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		lastErr = &WebhookError{StatusCode: resp.StatusCode}
		d.logger.Warn("webhook non-2xx response",
			zap.String("url", targetURL),
			zap.Int("status", resp.StatusCode),
			zap.Int("attempt", attempt+1),
		)
	}

	return lastErr
}

func (d *Dispatcher) sign(payload []byte) string {
	mac := hmac.New(sha256.New, d.hmacKey)
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func (d *Dispatcher) HandleRegistration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EventType   string `json:"event_type"`
		CallbackURL string `json:"callback_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	if req.EventType == "" || req.CallbackURL == "" {
		http.Error(w, "event_type and callback_url required", http.StatusBadRequest)
		return
	}

	d.RegisterCallback(req.EventType, req.CallbackURL)

	testEvt := &WebhookEvent{
		ID:        "test-" + time.Now().Format("20060102150405"),
		Type:      "webhook.test",
		Timestamp: time.Now(),
		Payload:   map[string]interface{}{"status": "registered"},
	}

	err := d.sendWebhook(r.Context(), req.CallbackURL, testEvt)
	if err != nil {
		d.logger.Warn("test webhook failed", zap.Error(err))
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{
		"status":     "registered",
		"event_type": req.EventType,
	})
}

func (d *Dispatcher) HandleTestFire(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL     string                 `json:"url"`
		Payload map[string]interface{} `json:"payload"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	evt := &WebhookEvent{
		ID:        "manual-" + time.Now().Format("20060102150405"),
		Type:      "webhook.manual_test",
		Timestamp: time.Now(),
		Payload:   req.Payload,
	}

	err := d.sendWebhook(r.Context(), req.URL, evt)
	if err != nil {
		http.Error(w, "delivery failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"status": "delivered"})
}

type WebhookError struct {
	StatusCode int
}

func (e *WebhookError) Error() string {
	return "webhook returned status " + http.StatusText(e.StatusCode)
}
