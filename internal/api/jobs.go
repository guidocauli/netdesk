package api

// Operazioni lunghe avviate dai client (GUI remota): raccolta dalle
// sorgenti, riconciliazione, retention, import delle reti, aggiornamento e
// controllo delle vulnerabilità. Girano sul server, una alla volta, con la
// configurazione e le credenziali del server; il client ne segue
// l'avanzamento con GET /api/v1/jobs/{id}.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/creds"
	"netdesk/internal/ops"
	"netdesk/internal/vulnops"
)

// Operazioni ammesse.
const (
	OpScan         = "scan"
	OpReconcile    = "reconcile"
	OpPrune        = "prune"
	OpNetworksSync = "networks-sync"
	OpVulnsUpdate  = "vulns-update"
	OpVulnsCheck   = "vulns-check"
)

// JobRequest è il corpo di POST /api/v1/jobs.
type JobRequest struct {
	Op      string            `json:"op"`
	Sources []string          `json:"sources,omitempty"` // per scan: nomi o "all"
	Adhoc   *collector.Source `json:"adhoc,omitempty"`   // per scan: sorgente puntuale
}

// JobStatus è la risposta di GET /api/v1/jobs/{id}.
type JobStatus struct {
	ID    string   `json:"id"`
	Op    string   `json:"op"`
	State string   `json:"state"` // running, ok, failed, canceled
	Lines []string `json:"lines"` // dalla riga ?from=N
	Next  int      `json:"next"`  // da passare come from alla richiesta seguente
	Error string   `json:"error,omitempty"`
	Actor string   `json:"actor"`
}

type job struct {
	mu      sync.Mutex
	id, op  string
	actor   string
	state   string
	lines   []string
	err     string
	cancel  context.CancelFunc
	started time.Time
	ended   time.Time
}

func (j *job) logf(f string, a ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.lines) < 10000 {
		j.lines = append(j.lines, fmt.Sprintf(f, a...))
	}
}

type jobs struct {
	mu      sync.Mutex
	seq     int
	byID    map[string]*job
	running *job
}

func (s *Server) routesJobs() {
	s.jobs = &jobs{byID: map[string]*job{}}
	s.mux.HandleFunc("GET /api/v1/sources", s.listSources)
	s.mux.HandleFunc("GET /api/v1/jobs/{id}", s.getJob)
	s.mux.HandleFunc("POST /api/v1/jobs", s.writeGuard(s.startJob))
	s.mux.HandleFunc("POST /api/v1/jobs/{id}/cancel", s.writeGuard(s.cancelJob))
}

// listSources elenca le sorgenti del server, senza segreti (le credenziali
// sono solo nomi).
func (s *Server) listSources(w http.ResponseWriter, r *http.Request) {
	out := s.cfg.Sources
	if out == nil {
		out = []collector.Source{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"sources": out, "kinds": ops.Kinds, "credentials": s.CredKey != nil})
}

func (s *Server) startJob(w http.ResponseWriter, r *http.Request) {
	var req JobRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "richiesta non valida: "+err.Error())
		return
	}
	run, err := s.prepareJob(req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.jobs.mu.Lock()
	if cur := s.jobs.running; cur != nil {
		s.jobs.mu.Unlock()
		writeErr(w, http.StatusConflict, fmt.Sprintf("è già in corso un'operazione (%s, avviata da %s)", cur.op, cur.actor))
		return
	}
	s.jobs.seq++
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{id: strconv.Itoa(s.jobs.seq), op: req.Op, actor: actor(r), state: "running", cancel: cancel, started: time.Now()}
	s.jobs.byID[j.id] = j
	s.jobs.running = j
	// Le operazioni concluse da più di un'ora si dimenticano.
	for id, o := range s.jobs.byID {
		o.mu.Lock()
		old := !o.ended.IsZero() && time.Since(o.ended) > time.Hour
		o.mu.Unlock()
		if old {
			delete(s.jobs.byID, id)
		}
	}
	s.jobs.mu.Unlock()
	go func() {
		defer cancel()
		err := run(ctx, j.logf)
		state, msg := "ok", ""
		switch {
		case err == nil:
		case errors.Is(err, context.Canceled):
			state, msg = "canceled", "operazione interrotta"
		default:
			state, msg = "failed", err.Error()
		}
		// Prima registra, poi segnala la fine: chi aspetta trova l'azione.
		s.Store.RecordAction(context.Background(), j.actor, "job."+j.op, "server", map[string]any{"state": state})
		s.jobs.mu.Lock()
		s.jobs.running = nil
		s.jobs.mu.Unlock()
		j.mu.Lock()
		j.state, j.err, j.ended = state, msg, time.Now()
		j.mu.Unlock()
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"id": j.id})
}

// prepareJob controlla la richiesta e prepara l'operazione.
func (s *Server) prepareJob(req JobRequest) (func(context.Context, ops.Logf) error, error) {
	cfg, st := s.cfg, s.Store
	switch req.Op {
	case OpScan:
		var sources []collector.Source
		switch {
		case req.Adhoc != nil && len(req.Sources) > 0:
			return nil, errors.New("indicare sorgenti oppure una scansione puntuale, non entrambe")
		case req.Adhoc != nil:
			if err := ops.ValidateSource(*req.Adhoc); err != nil {
				return nil, err
			}
			sources = []collector.Source{*req.Adhoc}
		default:
			var err error
			if sources, err = ops.Select(cfg, req.Sources...); err != nil {
				return nil, err
			}
		}
		var vault *creds.Vault
		if ops.NeedsVault(sources) {
			if s.CredKey == nil {
				return nil, errors.New("il server non può aprire le credenziali: serve credentials.key_file (o NETDESK_PASSPHRASE all'avvio di netdesk serve)")
			}
			v, err := creds.Load(cfg.Credentials.File, *s.CredKey)
			if err != nil {
				return nil, fmt.Errorf("credenziali del server: %w", err)
			}
			vault = v
		}
		return func(ctx context.Context, log ops.Logf) error {
			_, err := ops.Scan(ctx, cfg, st, vault, sources, log)
			return err
		}, nil
	case OpReconcile:
		return func(ctx context.Context, log ops.Logf) error { _, err := ops.Reconcile(ctx, cfg, st, log); return err }, nil
	case OpPrune:
		return func(ctx context.Context, log ops.Logf) error {
			_, err := ops.Prune(ctx, cfg, st, log, false)
			return err
		}, nil
	case OpNetworksSync:
		return func(ctx context.Context, log ops.Logf) error {
			_, err := ops.SyncNetworks(ctx, cfg, st, log)
			return err
		}, nil
	case OpVulnsUpdate:
		return func(ctx context.Context, log ops.Logf) error { return ops.UpdateVulnDB(ctx, cfg, st, "", log) }, nil
	case OpVulnsCheck:
		return func(ctx context.Context, log ops.Logf) error {
			cs, rs, err := vulnops.Check(ctx, st, cfg, "server")
			if err != nil {
				return err
			}
			log("%s", ops.DescribeCheck(cs))
			log("riconciliazione: %d finding aperti (%d nuovi, %d risolti)", rs.Open, rs.Opened, rs.Closed)
			return nil
		}, nil
	}
	return nil, fmt.Errorf("operazione sconosciuta %q", req.Op)
}

func (s *Server) findJob(w http.ResponseWriter, r *http.Request) *job {
	s.jobs.mu.Lock()
	j := s.jobs.byID[r.PathValue("id")]
	s.jobs.mu.Unlock()
	if j == nil {
		writeErr(w, http.StatusNotFound, "operazione inesistente o conclusa da tempo")
	}
	return j
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	j := s.findJob(w, r)
	if j == nil {
		return
	}
	from, _ := strconv.Atoi(r.URL.Query().Get("from"))
	j.mu.Lock()
	if from < 0 || from > len(j.lines) {
		from = len(j.lines)
	}
	st := JobStatus{ID: j.id, Op: j.op, State: j.state, Lines: append([]string{}, j.lines[from:]...), Next: len(j.lines), Error: j.err, Actor: j.actor}
	j.mu.Unlock()
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) cancelJob(w http.ResponseWriter, r *http.Request) {
	j := s.findJob(w, r)
	if j == nil {
		return
	}
	j.cancel()
	writeJSON(w, http.StatusOK, map[string]string{"id": j.id})
}
