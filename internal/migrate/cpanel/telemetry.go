package cpanel

import (
	"sort"
	"sync"
	"time"

	"github.com/google/uuid"
)

const maxTelemetryEvents = 120

// TelemetryEvent represents a single chronological log event during inspection or migration.
type TelemetryEvent struct {
	Timestamp     string `json:"timestamp"`
	TimestampUnix int64  `json:"timestamp_unix"`
	Level         string `json:"level"`
	Scope         string `json:"scope"`
	Message       string `json:"message"`
}

// WorkerProgress captures live per-mailbox sync progress from one concurrent worker.
type WorkerProgress struct {
	Email         string `json:"email"`
	Domain        string `json:"domain"`
	Stage         string `json:"stage"`
	Folder        string `json:"folder"`
	FolderCurrent int32  `json:"folder_current"`
	FolderTotal   int32  `json:"folder_total"`
	MailboxSynced int32  `json:"mailbox_synced"`
	MailboxTotal  int32  `json:"mailbox_total"`
	BytesDone     int64  `json:"bytes_done"`
	Pct           int32  `json:"pct"`
	Step          string `json:"step"`
}

// LiveTelemetry is a race-free real-time progress snapshot for the migration progress UI.
type LiveTelemetry struct {
	RunID           string           `json:"run_id"`
	Active          bool             `json:"active"`
	Mode            string           `json:"mode"`
	Phase           string           `json:"phase"`
	PhaseLabel      string           `json:"phase_label"`
	StepDetail      string           `json:"step_detail"`
	StartedAtUnix   int64            `json:"started_at_unix"`
	UpdatedAtUnix   int64            `json:"updated_at_unix"`
	ElapsedSeconds  int64            `json:"elapsed_seconds"`
	MsgsPerSec      float64          `json:"msgs_per_sec"`
	BytesPerSec     float64          `json:"bytes_per_sec"`
	ETASeconds      int64            `json:"eta_seconds"`
	DomainsTotal    int32            `json:"domains_total"`
	DomainsDone     int32            `json:"domains_done"`
	MailboxesTotal  int32            `json:"mailboxes_total"`
	MailboxesDone   int32            `json:"mailboxes_done"`
	TotalMessages   int64            `json:"total_messages"`
	SyncedMessages  int64            `json:"synced_messages"`
	SkippedMessages int64            `json:"skipped_messages"`
	FailedMessages  int64            `json:"failed_messages"`
	TotalBytes      int64            `json:"total_bytes"`
	BytesSynced     int64            `json:"bytes_synced"`
	ActiveWorkers   []WorkerProgress `json:"active_workers"`
	Events          []TelemetryEvent `json:"events"`
}

type runTelemetryState struct {
	snap            LiveTelemetry
	startedAt       time.Time
	streamStartedAt time.Time
	streamBaseMsgs  int64
	workers         map[string]WorkerProgress
}

// TelemetryStore tracks live per-run migration progress in memory for instant UI updates.
type TelemetryStore struct {
	mu   sync.RWMutex
	runs map[uuid.UUID]*runTelemetryState
}

// NewTelemetryStore creates an initialized thread-safe TelemetryStore.
func NewTelemetryStore() *TelemetryStore {
	return &TelemetryStore{
		runs: make(map[uuid.UUID]*runTelemetryState),
	}
}

func (s *TelemetryStore) getOrCreateLocked(runID uuid.UUID) *runTelemetryState {
	st, ok := s.runs[runID]
	if !ok {
		now := time.Now()
		st = &runTelemetryState{
			startedAt: now,
			workers:   make(map[string]WorkerProgress),
			snap: LiveTelemetry{
				RunID:         runID.String(),
				Active:        true,
				StartedAtUnix: now.UnixMilli(),
				UpdatedAtUnix: now.UnixMilli(),
				ETASeconds:    -1,
			},
		}
		s.runs[runID] = st
	}
	return st
}

// StartRun resets and initializes telemetry for an active inspect, migrate, or delta run.
func (s *TelemetryStore) StartRun(runID uuid.UUID, mode string, domainsTotal, mailboxesTotal int32, totalMessages, totalBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	s.runs[runID] = &runTelemetryState{
		startedAt: now,
		workers:   make(map[string]WorkerProgress),
		snap: LiveTelemetry{
			RunID:          runID.String(),
			Active:         true,
			Mode:           mode,
			Phase:          "connecting",
			PhaseLabel:     "Connecting to source server",
			StepDetail:     "Initializing SSH/SFTP session...",
			StartedAtUnix:  now.UnixMilli(),
			UpdatedAtUnix:  now.UnixMilli(),
			ETASeconds:     -1,
			DomainsTotal:   domainsTotal,
			MailboxesTotal: mailboxesTotal,
			TotalMessages:  totalMessages,
			TotalBytes:     totalBytes,
		},
	}
}

// SetPhase updates the active pipeline stage and description.
func (s *TelemetryStore) SetPhase(runID uuid.UUID, phase, label, detail string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	now := time.Now()
	st.snap.Active = true
	st.snap.Phase = phase
	if label != "" {
		st.snap.PhaseLabel = label
	}
	if detail != "" {
		st.snap.StepDetail = detail
	}
	if phase == "streaming" && st.streamStartedAt.IsZero() {
		st.streamStartedAt = now
		st.streamBaseMsgs = st.snap.SyncedMessages
	}
	st.snap.UpdatedAtUnix = now.UnixMilli()
}

// SetDomainsProgress updates domain provisioning/scanning progress counts.
func (s *TelemetryStore) SetDomainsProgress(runID uuid.UUID, done, total int32, detail string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	st.snap.DomainsDone = done
	if total > 0 {
		st.snap.DomainsTotal = total
	}
	if detail != "" {
		st.snap.StepDetail = detail
	}
	st.snap.UpdatedAtUnix = time.Now().UnixMilli()
}

// SetRunTotals updates expected totals when mailboxes/domains are scanned or expanded mid-run.
func (s *TelemetryStore) SetRunTotals(runID uuid.UUID, domainsTotal, mailboxesTotal int32, totalMessages, totalBytes int64) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	st.snap.DomainsTotal = domainsTotal
	st.snap.MailboxesTotal = mailboxesTotal
	st.snap.TotalMessages = totalMessages
	st.snap.TotalBytes = totalBytes
	st.snap.UpdatedAtUnix = time.Now().UnixMilli()
}

// UpdateAggregateProgress updates aggregate synced/skipped/failed message and byte counters.
func (s *TelemetryStore) UpdateAggregateProgress(runID uuid.UUID, mailboxesDone int32, syncedMsgs, skippedMsgs, failedMsgs, bytesSynced int64, detail string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	st.snap.MailboxesDone = mailboxesDone
	st.snap.SyncedMessages = syncedMsgs
	st.snap.SkippedMessages = skippedMsgs
	st.snap.FailedMessages = failedMsgs
	st.snap.BytesSynced = bytesSynced
	if detail != "" {
		st.snap.StepDetail = detail
	}
	st.snap.UpdatedAtUnix = time.Now().UnixMilli()
}

// UpsertWorker updates or inserts a worker's live mailbox progress card.
func (s *TelemetryStore) UpsertWorker(runID uuid.UUID, w WorkerProgress) {
	if s == nil || w.Email == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	st.workers[w.Email] = w
	st.snap.UpdatedAtUnix = time.Now().UnixMilli()
}

// RemoveWorker clears a finished worker from active lanes.
func (s *TelemetryStore) RemoveWorker(runID uuid.UUID, email string) {
	if s == nil || email == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if st, ok := s.runs[runID]; ok {
		delete(st.workers, email)
		st.snap.UpdatedAtUnix = time.Now().UnixMilli()
	}
}

// AddEvent appends a timestamped event to the bounded activity feed.
func (s *TelemetryStore) AddEvent(runID uuid.UUID, level, scope, msg string) {
	if s == nil || msg == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	now := time.Now()
	ev := TelemetryEvent{
		Timestamp:     now.Format("15:04:05"),
		TimestampUnix: now.UnixMilli(),
		Level:         level,
		Scope:         scope,
		Message:       msg,
	}
	st.snap.Events = append(st.snap.Events, ev)
	if len(st.snap.Events) > maxTelemetryEvents {
		st.snap.Events = append([]TelemetryEvent(nil), st.snap.Events[len(st.snap.Events)-maxTelemetryEvents:]...)
	}
	st.snap.UpdatedAtUnix = now.UnixMilli()
}

// FinishRun marks telemetry completed/failed while keeping events & final metrics readable in the UI.
func (s *TelemetryStore) FinishRun(runID uuid.UUID, phase, label, detail string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.getOrCreateLocked(runID)
	now := time.Now()
	st.snap.Active = false
	st.snap.Phase = phase
	if label != "" {
		st.snap.PhaseLabel = label
	}
	if detail != "" {
		st.snap.StepDetail = detail
	}
	st.workers = make(map[string]WorkerProgress)
	st.snap.ElapsedSeconds = int64(now.Sub(st.startedAt).Seconds())
	st.snap.ETASeconds = 0
	st.snap.UpdatedAtUnix = now.UnixMilli()
}

// Snapshot returns a race-free copy of the live telemetry with fresh rate/ETA calculations.
func (s *TelemetryStore) Snapshot(runID uuid.UUID) *LiveTelemetry {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.runs[runID]
	if !ok {
		return nil
	}

	out := st.snap
	now := time.Now()
	if out.Active {
		out.ElapsedSeconds = int64(now.Sub(st.startedAt).Seconds())
	}

	// Calculate throughput from streaming start when available, otherwise run start.
	rateAnchor := st.startedAt
	deltaMsgs := out.SyncedMessages
	if !st.streamStartedAt.IsZero() && out.SyncedMessages > st.streamBaseMsgs {
		rateAnchor = st.streamStartedAt
		deltaMsgs = out.SyncedMessages - st.streamBaseMsgs
	}
	rateSecs := now.Sub(rateAnchor).Seconds()
	if rateSecs >= 0.5 && deltaMsgs > 0 {
		out.MsgsPerSec = float64(deltaMsgs) / rateSecs
		out.BytesPerSec = float64(out.BytesSynced) / rateSecs
		remaining := out.TotalMessages - out.SyncedMessages - out.SkippedMessages
		if remaining > 0 && out.MsgsPerSec > 0.01 && out.Active {
			out.ETASeconds = int64(float64(remaining) / out.MsgsPerSec)
		} else if !out.Active || remaining <= 0 {
			out.ETASeconds = 0
		}
	} else {
		if out.Active {
			out.ETASeconds = -1
		} else {
			out.ETASeconds = 0
		}
	}

	out.ActiveWorkers = make([]WorkerProgress, 0, len(st.workers))
	for _, w := range st.workers {
		out.ActiveWorkers = append(out.ActiveWorkers, w)
	}
	sort.Slice(out.ActiveWorkers, func(i, j int) bool {
		return out.ActiveWorkers[i].Email < out.ActiveWorkers[j].Email
	})

	out.Events = append([]TelemetryEvent(nil), st.snap.Events...)
	return &out
}
