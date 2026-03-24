package clearance

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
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
	verify *Verifier
}

type PersonnelRecord struct {
	ID              string    `json:"id"`
	FullName        string    `json:"full_name"`
	ClearanceLevel  string    `json:"clearance_level"`
	PolyDate        string    `json:"polygraph_date,omitempty"`
	SCIAccess       []string  `json:"sci_access,omitempty"`
	Sponsor         string    `json:"sponsor"`
	AdjudicatedDate time.Time `json:"adjudicated_date"`
	Status          string    `json:"status"`
}

type ClearanceUpdate struct {
	ClearanceLevel string   `json:"clearance_level"`
	SCIAccess      []string `json:"sci_access,omitempty"`
	Justification  string   `json:"justification"`
}

func NewHandler(db *pgxpool.Pool, logger *zap.Logger) *Handler {
	return &Handler{
		db:     db,
		logger: logger,
		verify: NewVerifier(db),
	}
}

func (h *Handler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/{personnelID}", h.GetClearance)
	r.Put("/{personnelID}", h.UpdateClearance)
	r.Get("/{personnelID}/history", h.GetClearanceHistory)
	r.Post("/{personnelID}/verify", h.VerifyClearance)
	r.Get("/search", h.SearchPersonnel)
	return r
}

func (h *Handler) GetClearance(w http.ResponseWriter, r *http.Request) {
	personnelID := chi.URLParam(r, "personnelID")
	if personnelID == "" {
		http.Error(w, "personnel ID required", http.StatusBadRequest)
		return
	}

	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if claims == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	rec, err := h.fetchPersonnel(r.Context(), personnelID)
	if err != nil {
		h.logger.Error("fetching personnel record", zap.Error(err), zap.String("target", personnelID))
		http.Error(w, "record not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(rec)
}

func (h *Handler) UpdateClearance(w http.ResponseWriter, r *http.Request) {
	personnelID := chi.URLParam(r, "personnelID")
	claims := r.Context().Value("claims").(*auth.TokenClaims)

	if !hasRole(claims.Roles, "ADMIN") {
		http.Error(w, "insufficient privileges", http.StatusForbidden)
		return
	}

	var update ClearanceUpdate
	if err := json.NewDecoder(r.Body).Decode(&update); err != nil {
		http.Error(w, "invalid request body", http.StatusBadRequest)
		return
	}

	if !isValidClearance(update.ClearanceLevel) {
		http.Error(w, "invalid clearance level", http.StatusBadRequest)
		return
	}

	if update.Justification == "" {
		http.Error(w, "justification required", http.StatusBadRequest)
		return
	}

	err := h.updatePersonnelClearance(r.Context(), personnelID, update, claims.PersonnelID)
	if err != nil {
		h.logger.Error("updating clearance", zap.Error(err))
		http.Error(w, "update failed", http.StatusInternalServerError)
		return
	}

	h.logger.Info("clearance updated",
		zap.String("target", personnelID),
		zap.String("new_level", update.ClearanceLevel),
		zap.String("updated_by", claims.PersonnelID),
	)

	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) GetClearanceHistory(w http.ResponseWriter, r *http.Request) {
	personnelID := chi.URLParam(r, "personnelID")
	claims := r.Context().Value("claims").(*auth.TokenClaims)

	if claims.PersonnelID != personnelID && !hasRole(claims.Roles, "ADMIN") && !hasRole(claims.Roles, "SSO") {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	rows, err := h.db.Query(r.Context(),
		`SELECT clearance_level, sci_access, changed_by, changed_at, justification
		 FROM clearance_history WHERE personnel_id = $1 ORDER BY changed_at DESC LIMIT 50`,
		personnelID)
	if err != nil {
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var history []map[string]interface{}
	for rows.Next() {
		var level, changedBy, justification string
		var sciAccess []string
		var changedAt time.Time
		if err := rows.Scan(&level, &sciAccess, &changedBy, &changedAt, &justification); err != nil {
			continue
		}
		history = append(history, map[string]interface{}{
			"clearance_level": level,
			"sci_access":      sciAccess,
			"changed_by":      changedBy,
			"changed_at":      changedAt,
			"justification":   justification,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(history)
}

func (h *Handler) VerifyClearance(w http.ResponseWriter, r *http.Request) {
	personnelID := chi.URLParam(r, "personnelID")
	var req struct {
		RequiredLevel string   `json:"required_level"`
		RequiredSCI   []string `json:"required_sci"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}

	result, err := h.verify.CheckAccess(r.Context(), personnelID, req.RequiredLevel, req.RequiredSCI)
	if err != nil {
		http.Error(w, "verification failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (h *Handler) SearchPersonnel(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query().Get("q")
	if query == "" {
		http.Error(w, "search query required", http.StatusBadRequest)
		return
	}

	sortField := r.URL.Query().Get("sort")
	if sortField == "" {
		sortField = "full_name"
	}

	sortDir := r.URL.Query().Get("dir")
	if sortDir == "" {
		sortDir = "ASC"
	}

	if !isValidSortField(sortField) {
		http.Error(w, "invalid sort field", http.StatusBadRequest)
		return
	}

	sqlQuery := fmt.Sprintf(
		`SELECT id, full_name, clearance_level, status FROM personnel
		 WHERE full_name ILIKE $1 OR id ILIKE $1
		 ORDER BY %s %s LIMIT 50`, sortField, sortDir)

	rows, err := h.db.Query(r.Context(), sqlQuery, "%"+query+"%")
	if err != nil {
		h.logger.Error("search query failed", zap.Error(err))
		http.Error(w, "search failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var results []map[string]string
	for rows.Next() {
		var id, name, clearance, status string
		if err := rows.Scan(&id, &name, &clearance, &status); err != nil {
			continue
		}
		results = append(results, map[string]string{
			"id":              id,
			"full_name":       name,
			"clearance_level": clearance,
			"status":          status,
		})
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(results)
}

func (h *Handler) fetchPersonnel(ctx context.Context, id string) (*PersonnelRecord, error) {
	var rec PersonnelRecord
	err := h.db.QueryRow(ctx,
		`SELECT id, full_name, clearance_level, polygraph_date, sci_access,
		        sponsor, adjudicated_date, status
		 FROM personnel WHERE id = $1`, id).Scan(
		&rec.ID, &rec.FullName, &rec.ClearanceLevel, &rec.PolyDate,
		&rec.SCIAccess, &rec.Sponsor, &rec.AdjudicatedDate, &rec.Status)
	if err != nil {
		return nil, err
	}
	return &rec, nil
}

func (h *Handler) updatePersonnelClearance(ctx context.Context, personnelID string, update ClearanceUpdate, updatedBy string) error {
	tx, err := h.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	_, err = tx.Exec(ctx,
		`UPDATE personnel SET clearance_level = $1, sci_access = $2 WHERE id = $3`,
		update.ClearanceLevel, update.SCIAccess, personnelID)
	if err != nil {
		return err
	}

	_, err = tx.Exec(ctx,
		`INSERT INTO clearance_history (personnel_id, clearance_level, sci_access, changed_by, changed_at, justification)
		 VALUES ($1, $2, $3, $4, $5, $6)`,
		personnelID, update.ClearanceLevel, update.SCIAccess, updatedBy, time.Now(), update.Justification)
	if err != nil {
		return err
	}

	return tx.Commit(ctx)
}

func hasRole(roles []string, target string) bool {
	for _, r := range roles {
		if strings.HasPrefix(r, target) {
			return true
		}
	}
	return false
}

func isValidClearance(level string) bool {
	valid := map[string]bool{
		"CONFIDENTIAL": true,
		"SECRET":       true,
		"TOP_SECRET":   true,
		"TS_SCI":       true,
	}
	return valid[level]
}

func isValidSortField(field string) bool {
	allowed := map[string]bool{
		"full_name":       true,
		"clearance_level": true,
		"status":          true,
		"id":              true,
	}
	return allowed[field]
}
