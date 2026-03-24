package audit

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"go.uber.org/zap"
)

type EventType string

const (
	EventLogin          EventType = "LOGIN"
	EventLogout         EventType = "LOGOUT"
	EventDocAccess      EventType = "DOC_ACCESS"
	EventDocUpload      EventType = "DOC_UPLOAD"
	EventDocDelete      EventType = "DOC_DELETE"
	EventClearanceCheck EventType = "CLEARANCE_CHECK"
	EventClearanceMod   EventType = "CLEARANCE_MOD"
	EventEnclaveComm    EventType = "ENCLAVE_COMM"
	EventAdminAction    EventType = "ADMIN_ACTION"
	EventAuthFailure    EventType = "AUTH_FAILURE"
)

type Event struct {
	ID          string                 `json:"id"`
	Timestamp   time.Time              `json:"timestamp"`
	Type        EventType              `json:"type"`
	ActorID     string                 `json:"actor_id"`
	ActorIP     string                 `json:"actor_ip"`
	Resource    string                 `json:"resource,omitempty"`
	Action      string                 `json:"action"`
	Result      string                 `json:"result"`
	Details     map[string]interface{} `json:"details,omitempty"`
	SessionID   string                 `json:"session_id,omitempty"`
}

type Logger struct {
	db     *pgxpool.Pool
	zlog   *zap.Logger
	buffer chan *Event
}

func NewLogger(db *pgxpool.Pool, zlog *zap.Logger) *Logger {
	l := &Logger{
		db:     db,
		zlog:   zlog,
		buffer: make(chan *Event, 500),
	}
	go l.processBuffer()
	return l
}

func (l *Logger) Log(ctx context.Context, evt *Event) {
	if evt.Timestamp.IsZero() {
		evt.Timestamp = time.Now()
	}
	if evt.ID == "" {
		evt.ID = generateEventID()
	}

	select {
	case l.buffer <- evt:
	default:
		l.zlog.Warn("audit buffer full, writing synchronously")
		l.writeEvent(ctx, evt)
	}
}

func (l *Logger) LogAccess(ctx context.Context, actorID, actorIP, resource, result string) {
	l.Log(ctx, &Event{
		Type:     EventDocAccess,
		ActorID:  actorID,
		ActorIP:  actorIP,
		Resource: resource,
		Action:   "READ",
		Result:   result,
	})
}

func (l *Logger) LogAuth(ctx context.Context, actorID, actorIP, result string, details map[string]interface{}) {
	evtType := EventLogin
	if result != "SUCCESS" {
		evtType = EventAuthFailure
	}
	l.Log(ctx, &Event{
		Type:    evtType,
		ActorID: actorID,
		ActorIP: actorIP,
		Action:  "AUTHENTICATE",
		Result:  result,
		Details: details,
	})
}

func (l *Logger) processBuffer() {
	batch := make([]*Event, 0, 50)
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case evt := <-l.buffer:
			batch = append(batch, evt)
			if len(batch) >= 50 {
				l.writeBatch(batch)
				batch = batch[:0]
			}
		case <-ticker.C:
			if len(batch) > 0 {
				l.writeBatch(batch)
				batch = batch[:0]
			}
		}
	}
}

func (l *Logger) writeBatch(events []*Event) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	tx, err := l.db.Begin(ctx)
	if err != nil {
		l.zlog.Error("starting audit batch tx", zap.Error(err))
		return
	}

	for _, evt := range events {
		detailsJSON, _ := json.Marshal(evt.Details)
		_, err := tx.Exec(ctx,
			`INSERT INTO audit_log (id, timestamp, event_type, actor_id, actor_ip, resource, action, result, details, session_id)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
			evt.ID, evt.Timestamp, evt.Type, evt.ActorID, evt.ActorIP,
			evt.Resource, evt.Action, evt.Result, detailsJSON, evt.SessionID)
		if err != nil {
			l.zlog.Error("inserting audit event", zap.Error(err))
		}
	}

	if err := tx.Commit(ctx); err != nil {
		l.zlog.Error("committing audit batch", zap.Error(err))
		tx.Rollback(ctx)
	}
}

func (l *Logger) writeEvent(ctx context.Context, evt *Event) {
	detailsJSON, _ := json.Marshal(evt.Details)
	_, err := l.db.Exec(ctx,
		`INSERT INTO audit_log (id, timestamp, event_type, actor_id, actor_ip, resource, action, result, details, session_id)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
		evt.ID, evt.Timestamp, evt.Type, evt.ActorID, evt.ActorIP,
		evt.Resource, evt.Action, evt.Result, detailsJSON, evt.SessionID)
	if err != nil {
		l.zlog.Error("writing audit event", zap.Error(err))
	}
}

func generateEventID() string {
	b := make([]byte, 12)
	readRand(b)
	const hex = "0123456789abcdef"
	out := make([]byte, 24)
	for i, v := range b {
		out[i*2] = hex[v>>4]
		out[i*2+1] = hex[v&0x0f]
	}
	return string(out)
}

func readRand(b []byte) {
	for i := range b {
		b[i] = byte(time.Now().UnixNano() >> (i * 8))
	}
}
