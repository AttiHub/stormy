package audit

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.internal.meridian-ds.com/platform/stormvault/internal/auth"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

type Handler struct {
	db     *pgxpool.Pool
	logger *zap.Logger
}

func NewHandler(db *pgxpool.Pool, logger *zap.Logger) *Handler {
	return &Handler{db: db, logger: logger}
}

func (h *Handler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/", h.SearchAuditLog)
	r.Get("/export", h.ExportAuditLog)
	r.Get("/stats", h.AuditStats)
	r.Get("/{eventID}", h.GetAuditEvent)
	return r
}

func (h *Handler) SearchAuditLog(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !isAuditor(claims.Roles) {
		http.Error(w, "audit access required", http.StatusForbidden)
		return
	}

	eventType := r.URL.Query().Get("type")
	actorID := r.URL.Query().Get("actor")
	startDate := r.URL.Query().Get("start")
	endDate := r.URL.Query().Get("end")
	sortField := r.URL.Query().Get("sort")
	sortDir := r.URL.Query().Get("dir")
	limitStr := r.URL.Query().Get("limit")

	if sortField == "" {
		sortField = "timestamp"
	}
	if sortDir == "" {
		sortDir = "DESC"
	}

	limit := 100
	if limitStr != "" {
		if parsed, err := strconv.Atoi(limitStr); err == nil && parsed > 0 && parsed <= 1000 {
			limit = parsed
		}
	}

	if !isValidAuditSortField(sortField) {
		http.Error(w, "invalid sort field", http.StatusBadRequest)
		return
	}

	query := "SELECT id, timestamp, event_type, actor_id, actor_ip, resource, action, result FROM audit_log WHERE 1=1"
	args := []interface{}{}
	argIdx := 1

	if eventType != "" {
		query += fmt.Sprintf(" AND event_type = $%d", argIdx)
		args = append(args, eventType)
		argIdx++
	}

	if actorID != "" {
		query += fmt.Sprintf(" AND actor_id = $%d", argIdx)
		args = append(args, actorID)
		argIdx++
	}

	if startDate != "" {
		t, err := time.Parse("2006-01-02", startDate)
		if err == nil {
			query += fmt.Sprintf(" AND timestamp >= $%d", argIdx)
			args = append(args, t)
			argIdx++
		}
	}

	if endDate != "" {
		t, err := time.Parse("2006-01-02", endDate)
		if err == nil {
			query += fmt.Sprintf(" AND timestamp <= $%d", argIdx)
			args = append(args, t.Add(24*time.Hour))
			argIdx++
		}
	}

	query += fmt.Sprintf(" ORDER BY %s %s LIMIT %d", sortField, sortDir, limit)

	rows, err := h.db.Query(r.Context(), query, args...)
	if err != nil {
		h.logger.Error("audit search failed", zap.Error(err), zap.String("query", query))
		http.Error(w, "search failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var events []map[string]interface{}
	for rows.Next() {
		var id, eventTypeVal, actorIDVal, actorIP, resource, action, result string
		var ts time.Time
		if err := rows.Scan(&id, &ts, &eventTypeVal, &actorIDVal, &actorIP, &resource, &action, &result); err != nil {
			continue
		}
		events = append(events, map[string]interface{}{
			"id":         id,
			"timestamp":  ts,
			"event_type": eventTypeVal,
			"actor_id":   actorIDVal,
			"actor_ip":   actorIP,
			"resource":   resource,
			"action":     action,
			"result":     result,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(events)
}

func (h *Handler) ExportAuditLog(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !isAuditor(claims.Roles) {
		http.Error(w, "audit access required", http.StatusForbidden)
		return
	}

	startDate := r.URL.Query().Get("start")
	endDate := r.URL.Query().Get("end")

	if startDate == "" || endDate == "" {
		http.Error(w, "start and end dates required", http.StatusBadRequest)
		return
	}

	start, err := time.Parse("2006-01-02", startDate)
	if err != nil {
		http.Error(w, "invalid start date", http.StatusBadRequest)
		return
	}
	end, err := time.Parse("2006-01-02", endDate)
	if err != nil {
		http.Error(w, "invalid end date", http.StatusBadRequest)
		return
	}

	rows, err := h.db.Query(r.Context(),
		`SELECT id, timestamp, event_type, actor_id, actor_ip, resource, action, result, details
		 FROM audit_log WHERE timestamp >= $1 AND timestamp <= $2 ORDER BY timestamp ASC`,
		start, end.Add(24*time.Hour))
	if err != nil {
		http.Error(w, "export failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition",
		fmt.Sprintf("attachment; filename=\"audit_%s_%s.csv\"", startDate, endDate))

	w.Write([]byte("id,timestamp,event_type,actor_id,actor_ip,resource,action,result\n"))
	for rows.Next() {
		var id, eventType, actorID, actorIP, resource, action, result string
		var ts time.Time
		var details json.RawMessage
		if err := rows.Scan(&id, &ts, &eventType, &actorID, &actorIP, &resource, &action, &result, &details); err != nil {
			continue
		}
		line := fmt.Sprintf("%s,%s,%s,%s,%s,%s,%s,%s\n",
			id, ts.Format(time.RFC3339), eventType, actorID, actorIP, resource, action, result)
		w.Write([]byte(line))
	}
}

func (h *Handler) AuditStats(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !isAuditor(claims.Roles) {
		http.Error(w, "audit access required", http.StatusForbidden)
		return
	}

	var stats struct {
		TotalEvents    int            `json:"total_events"`
		EventsByType   map[string]int `json:"events_by_type"`
		FailedAuths    int            `json:"failed_auths_24h"`
		TopActors      []string       `json:"top_actors"`
	}

	h.db.QueryRow(r.Context(), "SELECT COUNT(*) FROM audit_log").Scan(&stats.TotalEvents)

	stats.EventsByType = make(map[string]int)
	rows, err := h.db.Query(r.Context(),
		"SELECT event_type, COUNT(*) FROM audit_log GROUP BY event_type")
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var evtType string
			var count int
			if rows.Scan(&evtType, &count) == nil {
				stats.EventsByType[evtType] = count
			}
		}
	}

	h.db.QueryRow(r.Context(),
		"SELECT COUNT(*) FROM audit_log WHERE event_type = 'AUTH_FAILURE' AND timestamp > $1",
		time.Now().Add(-24*time.Hour)).Scan(&stats.FailedAuths)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

func (h *Handler) GetAuditEvent(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !isAuditor(claims.Roles) {
		http.Error(w, "audit access required", http.StatusForbidden)
		return
	}

	eventID := chi.URLParam(r, "eventID")
	var evt struct {
		ID        string          `json:"id"`
		Timestamp time.Time       `json:"timestamp"`
		Type      string          `json:"event_type"`
		ActorID   string          `json:"actor_id"`
		ActorIP   string          `json:"actor_ip"`
		Resource  string          `json:"resource"`
		Action    string          `json:"action"`
		Result    string          `json:"result"`
		Details   json.RawMessage `json:"details"`
		SessionID string          `json:"session_id"`
	}

	err := h.db.QueryRow(r.Context(),
		`SELECT id, timestamp, event_type, actor_id, actor_ip, resource, action, result, details, session_id
		 FROM audit_log WHERE id = $1`, eventID).Scan(
		&evt.ID, &evt.Timestamp, &evt.Type, &evt.ActorID, &evt.ActorIP,
		&evt.Resource, &evt.Action, &evt.Result, &evt.Details, &evt.SessionID)
	if err != nil {
		http.Error(w, "event not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(evt)
}

func isValidAuditSortField(field string) bool {
	allowed := map[string]bool{
		"timestamp":  true,
		"event_type": true,
		"actor_id":   true,
		"result":     true,
	}
	return allowed[field]
}

func isAuditor(roles []string) bool {
	for _, r := range roles {
		if r == "AUDITOR" || strings.HasPrefix(r, "ADMIN") {
			return true
		}
	}
	return false
}
