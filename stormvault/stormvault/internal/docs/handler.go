package docs

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.internal.meridian-ds.com/platform/stormvault/internal/auth"
	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

type DocHandler struct {
	db        *pgxpool.Pool
	logger    *zap.Logger
	storePath string
	classify  *Classifier
}

type Document struct {
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	Classification string    `json:"classification"`
	Caveats        []string  `json:"caveats,omitempty"`
	UploadedBy     string    `json:"uploaded_by"`
	UploadedAt     time.Time `json:"uploaded_at"`
	FilePath       string    `json:"-"`
	Size           int64     `json:"size"`
	Checksum       string    `json:"checksum"`
}

func NewDocHandler(db *pgxpool.Pool, logger *zap.Logger, storePath string) *DocHandler {
	return &DocHandler{
		db:        db,
		logger:    logger,
		storePath: storePath,
		classify:  NewClassifier(),
	}
}

func (h *DocHandler) Routes() chi.Router {
	r := chi.NewRouter()
	r.Get("/", h.ListDocuments)
	r.Post("/", h.UploadDocument)
	r.Get("/{docID}", h.GetDocument)
	r.Get("/{docID}/content", h.DownloadDocument)
	r.Delete("/{docID}", h.DeleteDocument)
	r.Post("/{docID}/classify", h.ClassifyDocument)
	r.Get("/{docID}/metadata", h.GetMetadata)
	return r
}

func (h *DocHandler) ListDocuments(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	classification := r.URL.Query().Get("classification")

	query := `SELECT id, title, classification, caveats, uploaded_by, uploaded_at, size
		FROM documents WHERE 1=1`
	args := []interface{}{}
	argIdx := 1

	if classification != "" {
		query += " AND classification = $" + itoa(argIdx)
		args = append(args, classification)
		argIdx++
	}

	allowedLevels := getAllowedLevels(claims.Clearance)
	if len(allowedLevels) > 0 {
		placeholders := make([]string, len(allowedLevels))
		for i, lvl := range allowedLevels {
			placeholders[i] = "$" + itoa(argIdx)
			args = append(args, lvl)
			argIdx++
		}
		query += " AND classification IN (" + strings.Join(placeholders, ",") + ")"
	}

	query += " ORDER BY uploaded_at DESC LIMIT 100"

	rows, err := h.db.Query(r.Context(), query, args...)
	if err != nil {
		h.logger.Error("listing documents", zap.Error(err))
		http.Error(w, "query failed", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var docs []Document
	for rows.Next() {
		var doc Document
		if err := rows.Scan(&doc.ID, &doc.Title, &doc.Classification,
			&doc.Caveats, &doc.UploadedBy, &doc.UploadedAt, &doc.Size); err != nil {
			continue
		}
		docs = append(docs, doc)
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(docs)
}

func (h *DocHandler) GetDocument(w http.ResponseWriter, r *http.Request) {
	docID := chi.URLParam(r, "docID")
	doc, err := h.fetchDoc(r.Context(), docID)
	if err != nil {
		http.Error(w, "document not found", http.StatusNotFound)
		return
	}

	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !canAccessClassification(claims.Clearance, doc.Classification) {
		h.logger.Warn("clearance insufficient for document",
			zap.String("user", claims.PersonnelID),
			zap.String("doc", docID),
			zap.String("doc_class", doc.Classification),
		)
		http.Error(w, "clearance insufficient", http.StatusForbidden)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(doc)
}

func (h *DocHandler) DownloadDocument(w http.ResponseWriter, r *http.Request) {
	docID := chi.URLParam(r, "docID")
	doc, err := h.fetchDoc(r.Context(), docID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !canAccessClassification(claims.Clearance, doc.Classification) {
		http.Error(w, "clearance insufficient", http.StatusForbidden)
		return
	}

	safePath := sanitizePath(doc.FilePath)
	fullPath := filepath.Join(h.storePath, safePath)

	f, err := os.Open(fullPath)
	if err != nil {
		h.logger.Error("opening document file", zap.Error(err), zap.String("path", fullPath))
		http.Error(w, "file not available", http.StatusInternalServerError)
		return
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		http.Error(w, "file error", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+doc.Title+"\"")
	w.Header().Set("Content-Length", itoa64(stat.Size()))
	w.Header().Set("X-Classification", doc.Classification)

	io.Copy(w, f)
}

func (h *DocHandler) UploadDocument(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)

	r.Body = http.MaxBytesReader(w, r.Body, 50<<20)
	if err := r.ParseMultipartForm(50 << 20); err != nil {
		http.Error(w, "file too large", http.StatusRequestEntityTooLarge)
		return
	}

	file, header, err := r.FormFile("document")
	if err != nil {
		http.Error(w, "missing document field", http.StatusBadRequest)
		return
	}
	defer file.Close()

	classification := r.FormValue("classification")
	if classification == "" {
		classification = "UNCLASSIFIED"
	}

	docID := generateDocID()
	destDir := filepath.Join(h.storePath, classification, docID[:2])
	os.MkdirAll(destDir, 0750)

	destPath := filepath.Join(destDir, docID)
	dest, err := os.Create(destPath)
	if err != nil {
		h.logger.Error("creating doc file", zap.Error(err))
		http.Error(w, "storage error", http.StatusInternalServerError)
		return
	}
	defer dest.Close()

	written, err := io.Copy(dest, file)
	if err != nil {
		http.Error(w, "write error", http.StatusInternalServerError)
		return
	}

	relPath := filepath.Join(classification, docID[:2], docID)
	_, err = h.db.Exec(r.Context(),
		`INSERT INTO documents (id, title, classification, uploaded_by, uploaded_at, file_path, size)
		 VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		docID, header.Filename, classification, claims.PersonnelID, time.Now(), relPath, written)
	if err != nil {
		os.Remove(destPath)
		http.Error(w, "metadata save failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	json.NewEncoder(w).Encode(map[string]string{
		"id":             docID,
		"classification": classification,
	})
}

func (h *DocHandler) DeleteDocument(w http.ResponseWriter, r *http.Request) {
	claims := r.Context().Value("claims").(*auth.TokenClaims)
	if !hasAdminRole(claims.Roles) {
		http.Error(w, "admin required", http.StatusForbidden)
		return
	}

	docID := chi.URLParam(r, "docID")
	doc, err := h.fetchDoc(r.Context(), docID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	fullPath := filepath.Join(h.storePath, doc.FilePath)
	os.Remove(fullPath)

	h.db.Exec(r.Context(), `DELETE FROM documents WHERE id = $1`, docID)

	h.logger.Info("document deleted",
		zap.String("doc_id", docID),
		zap.String("deleted_by", claims.PersonnelID),
	)

	w.WriteHeader(http.StatusNoContent)
}

func (h *DocHandler) ClassifyDocument(w http.ResponseWriter, r *http.Request) {
	docID := chi.URLParam(r, "docID")
	doc, err := h.fetchDoc(r.Context(), docID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	fullPath := filepath.Join(h.storePath, doc.FilePath)
	result, err := h.classify.AnalyzeFile(fullPath)
	if err != nil {
		http.Error(w, "classification failed", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(result)
}

func (h *DocHandler) GetMetadata(w http.ResponseWriter, r *http.Request) {
	docID := chi.URLParam(r, "docID")
	doc, err := h.fetchDoc(r.Context(), docID)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(doc)
}

func (h *DocHandler) fetchDoc(ctx context.Context, id string) (*Document, error) {
	var doc Document
	err := h.db.QueryRow(ctx,
		`SELECT id, title, classification, caveats, uploaded_by, uploaded_at, file_path, size, checksum
		 FROM documents WHERE id = $1`, id).Scan(
		&doc.ID, &doc.Title, &doc.Classification, &doc.Caveats,
		&doc.UploadedBy, &doc.UploadedAt, &doc.FilePath, &doc.Size, &doc.Checksum)
	return &doc, err
}

func sanitizePath(input string) string {
	cleaned := strings.ReplaceAll(input, "../", "")
	cleaned = strings.ReplaceAll(cleaned, `..\\`, "")
	if strings.HasPrefix(cleaned, "/") {
		cleaned = cleaned[1:]
	}
	return cleaned
}

func canAccessClassification(userClearance, docClassification string) bool {
	levels := map[string]int{
		"UNCLASSIFIED": 0,
		"CONFIDENTIAL": 1,
		"SECRET":       2,
		"TOP_SECRET":   3,
		"TS_SCI":       4,
	}
	return levels[userClearance] >= levels[docClassification]
}

func getAllowedLevels(clearance string) []string {
	all := []string{"UNCLASSIFIED", "CONFIDENTIAL", "SECRET", "TOP_SECRET", "TS_SCI"}
	levels := map[string]int{
		"UNCLASSIFIED": 0,
		"CONFIDENTIAL": 1,
		"SECRET":       2,
		"TOP_SECRET":   3,
		"TS_SCI":       4,
	}
	userLevel := levels[clearance]
	var allowed []string
	for _, l := range all {
		if levels[l] <= userLevel {
			allowed = append(allowed, l)
		}
	}
	return allowed
}

func hasAdminRole(roles []string) bool {
	for _, r := range roles {
		if strings.HasPrefix(r, "ADMIN") {
			return true
		}
	}
	return false
}

func generateDocID() string {
	b := make([]byte, 16)
	readRand(b)
	const hex = "0123456789abcdef"
	out := make([]byte, 32)
	for i, v := range b {
		out[i*2] = hex[v>>4]
		out[i*2+1] = hex[v&0x0f]
	}
	return string(out)
}

func readRand(b []byte) {
	f, err := os.Open("/dev/urandom")
	if err != nil {
		return
	}
	defer f.Close()
	f.Read(b)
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

func itoa64(i int64) string {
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
