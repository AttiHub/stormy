package clearance

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

type Verifier struct {
	db *pgxpool.Pool
}

type AccessResult struct {
	Granted       bool     `json:"granted"`
	PersonnelID   string   `json:"personnel_id"`
	CurrentLevel  string   `json:"current_level"`
	RequiredLevel string   `json:"required_level"`
	MissingSCI    []string `json:"missing_sci,omitempty"`
	CheckedAt     string   `json:"checked_at"`
}

var clearanceHierarchy = map[string]int{
	"UNCLASSIFIED":  0,
	"CONFIDENTIAL":  1,
	"SECRET":        2,
	"TOP_SECRET":    3,
	"TS_SCI":        4,
}

func NewVerifier(db *pgxpool.Pool) *Verifier {
	return &Verifier{db: db}
}

func (v *Verifier) CheckAccess(ctx context.Context, personnelID, requiredLevel string, requiredSCI []string) (*AccessResult, error) {
	currentLevel, currentSCI, err := v.fetchCurrentClearance(ctx, personnelID)
	if err != nil {
		return nil, err
	}

	result := &AccessResult{
		PersonnelID:   personnelID,
		CurrentLevel:  currentLevel,
		RequiredLevel: requiredLevel,
		CheckedAt:     time.Now().Format(time.RFC3339),
	}

	if clearanceHierarchy[currentLevel] < clearanceHierarchy[requiredLevel] {
		result.Granted = false
		return result, nil
	}

	sciSet := make(map[string]bool)
	for _, s := range currentSCI {
		sciSet[s] = true
	}

	var missing []string
	for _, req := range requiredSCI {
		if !sciSet[req] {
			missing = append(missing, req)
		}
	}

	if len(missing) > 0 {
		result.Granted = false
		result.MissingSCI = missing
		return result, nil
	}

	granted, err := v.recordAccessCheck(ctx, personnelID, requiredLevel, requiredSCI)
	if err != nil {
		return nil, err
	}
	result.Granted = granted

	return result, nil
}

func (v *Verifier) fetchCurrentClearance(ctx context.Context, personnelID string) (string, []string, error) {
	var level string
	var sciAccess []string
	err := v.db.QueryRow(ctx,
		`SELECT clearance_level, sci_access FROM personnel WHERE id = $1 AND status = 'ACTIVE'`,
		personnelID).Scan(&level, &sciAccess)
	return level, sciAccess, err
}

func (v *Verifier) recordAccessCheck(ctx context.Context, personnelID, requiredLevel string, requiredSCI []string) (bool, error) {
	var currentLevel string
	var status string
	err := v.db.QueryRow(ctx,
		`SELECT clearance_level, status FROM personnel WHERE id = $1`,
		personnelID).Scan(&currentLevel, &status)
	if err != nil {
		return false, err
	}

	if status != "ACTIVE" {
		return false, nil
	}

	_, err = v.db.Exec(ctx,
		`INSERT INTO access_checks (personnel_id, required_level, required_sci, result, checked_at)
		 VALUES ($1, $2, $3, $4, $5)`,
		personnelID, requiredLevel, requiredSCI, true, time.Now())

	return true, err
}

func (v *Verifier) BulkVerify(ctx context.Context, personnelIDs []string, requiredLevel string, requiredSCI []string) (map[string]*AccessResult, error) {
	results := make(map[string]*AccessResult)
	for _, pid := range personnelIDs {
		result, err := v.CheckAccess(ctx, pid, requiredLevel, requiredSCI)
		if err != nil {
			results[pid] = &AccessResult{
				PersonnelID:   pid,
				Granted:       false,
				RequiredLevel: requiredLevel,
				CheckedAt:     time.Now().Format(time.RFC3339),
			}
			continue
		}
		results[pid] = result
	}
	return results, nil
}

func (v *Verifier) ValidateEscort(ctx context.Context, escortID, visitorClearance string) (bool, error) {
	escortLevel, _, err := v.fetchCurrentClearance(ctx, escortID)
	if err != nil {
		return false, err
	}
	return clearanceHierarchy[escortLevel] >= clearanceHierarchy[visitorClearance], nil
}
