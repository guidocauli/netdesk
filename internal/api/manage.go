package api

// Endpoint di gestione (scrittura). Sono attivi solo con api.write: true.
// Ogni scrittura vuole Content-Type application/json: un form HTML o una
// richiesta "semplice" da un'altra pagina web non passano (niente CSRF verso
// un server locale senza token), e una richiesta con Origin di un altro sito
// è rifiutata.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"netdesk/internal/store"
)

// maxBody limita il corpo di una richiesta di gestione.
const maxBody = 64 << 10

func (s *Server) routesManage() {
	s.mux.HandleFunc("GET /api/v1/networks", s.listNetworks)
	s.mux.HandleFunc("GET /api/v1/actions", s.listActions)
	s.mux.HandleFunc("GET /api/v1/vulns", s.listVulns)
	s.mux.HandleFunc("GET /api/v1/vulns/status", s.vulnStatus)
	s.mux.HandleFunc("GET /api/v1/vulns/self", s.vulnSelf)
	s.mux.HandleFunc("GET /api/v1/assets/{id}/packages", s.listPackages)
	w := func(h http.HandlerFunc) http.HandlerFunc { return s.writeGuard(h) }
	s.mux.HandleFunc("POST /api/v1/vulns/check", w(s.vulnCheck))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/edit", w(s.editAsset))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/confirm", w(s.confirmAsset))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/retire", w(s.retireAsset))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/reactivate", w(s.reactivateAsset))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/merge", w(s.mergeAsset))
	s.mux.HandleFunc("POST /api/v1/assets/{id}/split", w(s.splitAsset))
	s.mux.HandleFunc("POST /api/v1/distinct", w(s.markDistinct))
	s.mux.HandleFunc("POST /api/v1/findings/{id}/accept", w(s.acceptFinding))
	s.mux.HandleFunc("POST /api/v1/findings/{id}/unaccept", w(s.unacceptFinding))
	s.mux.HandleFunc("POST /api/v1/networks", w(s.addNetwork))
	s.mux.HandleFunc("POST /api/v1/networks/{id}", w(s.editNetwork))
	s.mux.HandleFunc("DELETE /api/v1/networks/{id}", w(s.deleteNetwork))
}

// writeGuard applica le regole comuni delle scritture.
func (s *Server) writeGuard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.write {
			writeErr(w, http.StatusForbidden, "scrittura disattivata sul server (api.write: false)")
			return
		}
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" {
			writeErr(w, http.StatusUnsupportedMediaType, "serve Content-Type: application/json")
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			u, err := url.Parse(o)
			if err != nil || u.Host != r.Host {
				writeErr(w, http.StatusForbidden, "richiesta da un'altra origine rifiutata")
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)
		h(w, r)
	}
}

// actor identifica chi scrive: il nome dichiarato dal client (non
// verificato: il token è uno solo) e l'indirizzo da cui arriva.
func actor(r *http.Request) string {
	claimed := strings.TrimSpace(r.Header.Get("X-NetDesk-Actor"))
	if len(claimed) > 64 {
		claimed = claimed[:64]
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if claimed == "" {
		claimed = "anonimo"
	}
	return "api:" + claimed + "@" + host
}

// decode legge il corpo JSON (vuoto ammesso) rifiutando i campi sconosciuti.
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			writeErr(w, http.StatusRequestEntityTooLarge, "corpo della richiesta troppo grande")
			return false
		}
		writeErr(w, http.StatusBadRequest, "JSON non valido: "+err.Error())
		return false
	}
	if dec.More() {
		writeErr(w, http.StatusBadRequest, "JSON non valido: dati dopo l'oggetto")
		return false
	}
	return true
}

// manageResult traduce l'esito di un'azione in una risposta.
func manageResult(w http.ResponseWriter, err error, ok any) {
	switch {
	case err == nil:
		if ok == nil {
			ok = map[string]string{"result": "ok"}
		}
		writeJSON(w, http.StatusOK, ok)
	case errors.Is(err, store.ErrNotFound):
		writeErr(w, http.StatusNotFound, "non trovato")
	case store.IsInvalid(err):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) editAsset(w http.ResponseWriter, r *http.Request) {
	var p store.AssetPatch
	if !decode(w, r, &p) {
		return
	}
	manageResult(w, s.Store.UpdateAsset(r.Context(), r.PathValue("id"), p, actor(r)), nil)
}

func (s *Server) confirmAsset(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Kind string `json:"kind"`
		Name string `json:"name"`
	}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.ConfirmAsset(r.Context(), r.PathValue("id"), b.Kind, b.Name, actor(r)), nil)
}

func (s *Server) retireAsset(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.RetireAsset(r.Context(), r.PathValue("id"), actor(r)), nil)
}

func (s *Server) reactivateAsset(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.ReactivateAsset(r.Context(), r.PathValue("id"), actor(r)), nil)
}

func (s *Server) mergeAsset(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Into string `json:"into"`
	}
	if !decode(w, r, &b) {
		return
	}
	if b.Into == "" {
		writeErr(w, http.StatusBadRequest, "manca \"into\": l'asset in cui unire")
		return
	}
	manageResult(w, s.Store.MergeAssets(r.Context(), r.PathValue("id"), b.Into, actor(r)), nil)
}

func (s *Server) splitAsset(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Ref string `json:"ref"`
	}
	if !decode(w, r, &b) {
		return
	}
	id, err := s.Store.SplitRef(r.Context(), r.PathValue("id"), b.Ref, actor(r))
	manageResult(w, err, map[string]string{"result": "ok", "id": id})
}

func (s *Server) markDistinct(w http.ResponseWriter, r *http.Request) {
	var b struct {
		A string `json:"a"`
		B string `json:"b"`
	}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.MarkDistinct(r.Context(), b.A, b.B, actor(r)), nil)
}

func (s *Server) acceptFinding(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Note  string     `json:"note"`
		Until *time.Time `json:"until,omitempty"`
	}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.AckFinding(r.Context(), r.PathValue("id"), b.Note, b.Until, actor(r)), nil)
}

func (s *Server) unacceptFinding(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !decode(w, r, &b) {
		return
	}
	manageResult(w, s.Store.UnackFinding(r.Context(), r.PathValue("id"), actor(r)), nil)
}

func (s *Server) listNetworks(w http.ResponseWriter, r *http.Request) {
	rows, err := s.Store.ListNetworks(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) addNetwork(w http.ResponseWriter, r *http.Request) {
	var in store.NetworkInput
	if !decode(w, r, &in) {
		return
	}
	id, err := s.Store.AddNetwork(r.Context(), in, actor(r))
	manageResult(w, err, map[string]string{"result": "ok", "id": id})
}

func (s *Server) editNetwork(w http.ResponseWriter, r *http.Request) {
	var in store.NetworkInput
	if !decode(w, r, &in) {
		return
	}
	manageResult(w, s.Store.UpdateNetwork(r.Context(), r.PathValue("id"), in, actor(r)), nil)
}

func (s *Server) deleteNetwork(w http.ResponseWriter, r *http.Request) {
	manageResult(w, s.Store.DeleteNetwork(r.Context(), r.PathValue("id"), actor(r)), nil)
}

// listActions: /api/v1/actions?limit=200&target=asset:ID
func (s *Server) listActions(w http.ResponseWriter, r *http.Request) {
	limit, ok := intParam(w, r, "limit", 500, 1, 10000)
	if !ok {
		return
	}
	rows, err := s.Store.ListActions(r.Context(), limit, r.URL.Query().Get("target"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rows)
}
