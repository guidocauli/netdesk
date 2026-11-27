// Package api espone la REST API di NetDesk, usata dall'interfaccia e dai report.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"netdesk/internal/config"
	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
	"netdesk/internal/model"
	"netdesk/internal/store"
	"netdesk/internal/version"
	"netdesk/internal/web"
)

// Server è il server HTTP dell'API.
type Server struct {
	Store *store.Store
	Token string
	write bool
	cfg   *config.Config
	mux   *http.ServeMux
	jobs  *jobs
	// CredKey apre le credenziali del server per le scansioni avviate dai
	// client; nil = scansioni con credenziali non disponibili.
	CredKey *creds.Key
}

// Options regola il server.
type Options struct {
	Token string
	Web   bool // interfaccia per il browser su "/"
	Write bool // funzioni di gestione (scrittura) sotto /api/v1/
	// Config serve per il controllo delle vulnerabilità (database locale,
	// soglie); nil = configurazione predefinita.
	Config *config.Config
	// CredKey: vedi Server.CredKey.
	CredKey *creds.Key
}

// New crea il server con le rotte della v1 e l'interfaccia web.
func New(st *store.Store, token string) *Server {
	return NewWithOptions(st, Options{Token: token, Web: true})
}

// NewWithOptions crea il server; con Web falso risponde solo sotto /api/.
func NewWithOptions(st *store.Store, o Options) *Server {
	s := &Server{Store: st, Token: o.Token, write: o.Write, cfg: o.Config, mux: http.NewServeMux(), CredKey: o.CredKey}
	if s.cfg == nil {
		s.cfg = config.Default()
	}
	s.mux.HandleFunc("GET /api/v1/health", s.health)
	s.mux.HandleFunc("GET /api/v1/ips", s.listIPs)
	s.mux.HandleFunc("GET /api/v1/findings", s.listFindings)
	s.mux.HandleFunc("GET /api/v1/links", s.listLinks)
	s.mux.HandleFunc("GET /api/v1/vlans", s.listVLANs)
	s.mux.HandleFunc("GET /api/v1/vxlan", s.listVXLAN)
	s.mux.HandleFunc("GET /api/v1/summary", s.summary)
	s.mux.HandleFunc("GET /api/v1/scans", s.listScans)
	s.mux.HandleFunc("GET /api/v1/assets", s.listAssets)
	s.mux.HandleFunc("GET /api/v1/assets/{id}", s.getAsset)
	s.mux.HandleFunc("GET /api/v1/map", s.mapGraph)
	s.routesManage()
	s.routesJobs()
	s.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) { writeErr(w, http.StatusNotFound, "endpoint inesistente") })
	if !o.Web {
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "interfaccia web disattivata: usare netdesk-gui o la REST API sotto /api/v1/", http.StatusNotFound)
		})
		return s
	}
	ui := web.Handler()
	s.mux.Handle("/help/", web.HelpHandler())
	s.mux.Handle("/help", http.RedirectHandler("/help/", http.StatusMovedPermanently))
	s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "metodo non consentito", http.StatusMethodNotAllowed)
			return
		}
		ui.ServeHTTP(w, r)
	})
	return s
}

// CheckListen rifiuta un indirizzo non locale senza token.
func CheckListen(addr, token string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	local := host == "localhost" || (ip != nil && ip.IsLoopback())
	if !local && token == "" {
		return errNoToken
	}
	return nil
}

type apiError string

func (e apiError) Error() string { return string(e) }

const errNoToken = apiError("per ascoltare su un indirizzo non locale serve api.token")

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	// Il token protegge i dati (/api/); l'interfaccia statica non ne contiene.
	if s.Token != "" && strings.HasPrefix(r.URL.Path, "/api/") {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.Token)) != 1 {
			writeErr(w, http.StatusUnauthorized, "token mancante o errato")
			return
		}
	}
	w.Header().Set("Server", version.Name+"/"+version.Version)
	s.mux.ServeHTTP(w, r)
	log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start).Round(time.Millisecond))
}

func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	v, err := s.Store.SchemaVersion()
	out := map[string]any{"name": version.Name, "version": version.Version, "database": s.Store.D.Name(), "schema": v, "write": s.write}
	if err != nil {
		out["error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

// listIPs: /api/v1/ips?family=4|6&network=CIDR&scope=global&link_local=1&kind=vm&limit=100
func (s *Server) listIPs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := model.IPFilter{
		Network:          q.Get("network"),
		Scope:            ipaddr.Scope(q.Get("scope")),
		IncludeLinkLocal: q.Get("link_local") == "1" || q.Get("link_local") == "true",
		AssetKind:        model.AssetKind(q.Get("kind")),
	}
	switch q.Get("family") {
	case "", "all":
	case "4", "ipv4":
		f.Family = ipaddr.V4
	case "6", "ipv6":
		f.Family = ipaddr.V6
	default:
		writeErr(w, http.StatusBadRequest, "family deve essere 4 o 6")
		return
	}
	if v := q.Get("vlan"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 4094 {
			writeErr(w, http.StatusBadRequest, "vlan non valida")
			return
		}
		f.VLAN = n
	}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 || n > 100000 {
			writeErr(w, http.StatusBadRequest, "limit non valido")
			return
		}
		f.Limit = n
	}
	rows, err := s.Store.ListIPs(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if rows == nil {
		rows = []store.IPRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// listFindings: /api/v1/findings?state=open|accepted|active|closed|all&rule=dns_orphan
// (all=1 equivale a state=all, per compatibilità)
func (s *Server) listFindings(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.FindingFilter{State: q.Get("state"), Rule: q.Get("rule")}
	if q.Get("all") == "1" || q.Get("all") == "true" {
		f.State = store.FindingsAll
	}
	if !store.ValidFindingState(f.State) {
		writeErr(w, http.StatusBadRequest, "state non valido: open, accepted, active, closed, all")
		return
	}
	rows, err := s.Store.ListFindings(r.Context(), f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []store.FindingRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// listLinks: /api/v1/links?method=lldp|cdp|fdb
func (s *Server) listLinks(w http.ResponseWriter, r *http.Request) {
	m := r.URL.Query().Get("method")
	if m != "" && m != "lldp" && m != "cdp" && m != "fdb" {
		writeErr(w, http.StatusBadRequest, "method deve essere lldp, cdp o fdb")
		return
	}
	rows, err := s.Store.ListLinks(r.Context(), m)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []store.LinkRow{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// listVLANs: /api/v1/vlans oppure /api/v1/vlans?vlan=10 (con i membri)
func (s *Server) listVLANs(w http.ResponseWriter, r *http.Request) {
	vlan := 0
	if v := r.URL.Query().Get("vlan"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 4094 {
			writeErr(w, http.StatusBadRequest, "vlan non valida")
			return
		}
		vlan = n
	}
	rows, err := s.Store.ListVLANs(r.Context(), vlan)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []store.VLANInfo{}
	}
	writeJSON(w, http.StatusOK, rows)
}

// listVXLAN: /api/v1/vxlan
func (s *Server) listVXLAN(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.ListVNIs(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rows == nil {
		rows = []store.VNIInfo{}
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) summary(w http.ResponseWriter, r *http.Request) {
	sum, err := s.Store.Summary(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sum)
}

func (s *Server) listScans(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(w, r, "limit", 50, 1, 1000)
	if !ok {
		return
	}
	rows, err := s.Store.ListScans(r.Context(), limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

// listAssets: /api/v1/assets?kind=vm&status=active&q=galaxy&limit=100
func (s *Server) listAssets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, ok := intParam(w, r, "limit", 0, 1, 100000)
	if !ok {
		return
	}
	rows, err := s.Store.ListAssets(r.Context(), store.AssetFilter{Kind: q.Get("kind"), Status: q.Get("status"),
		Query: q.Get("q"), Limit: limit})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) getAsset(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetAsset(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "asset inesistente")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, d)
}

// mapGraph: /api/v1/map?vlan=10&vms=0
func (s *Server) mapGraph(w http.ResponseWriter, r *http.Request) {
	vlan, ok := intParam(w, r, "vlan", 0, 1, 4094)
	if !ok {
		return
	}
	g, err := s.Store.Map(r.Context(), vlan, r.URL.Query().Get("vms") != "0")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, g)
}

// intParam legge un parametro intero facoltativo nell'intervallo [lo, hi].
func intParam(w http.ResponseWriter, r *http.Request, name string, def, lo, hi int) (int, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return def, true
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s deve essere tra %d e %d", name, lo, hi))
		return 0, false
	}
	return n, true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
