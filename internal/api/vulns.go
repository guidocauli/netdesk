package api

// Endpoint delle vulnerabilità note.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>

import (
	"errors"
	"net/http"
	"strconv"

	"netdesk/internal/store"
	"netdesk/internal/vulnops"
)

// listVulns: /api/v1/vulns?asset=ID&min=high&fixable=1&q=openssl&all=1&limit=500
// Senza all=1 restituisce solo quelle che superano la soglia (vulns.min_severity).
func (s *Server) listVulns(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.VulnFilter{AssetID: q.Get("asset"), MinSeverity: q.Get("min"), Query: q.Get("q"),
		FixableOnly: q.Get("fixable") == "1" || q.Get("fixable") == "true"}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100000 {
			writeErr(w, http.StatusBadRequest, "limit non valido")
			return
		}
		f.Limit = n
	}
	all := q.Get("all") == "1" || q.Get("all") == "true"
	rows, err := s.Store.ListVulns(r.Context(), f)
	if store.IsInvalid(err) {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !all {
		kept := rows[:0]
		for _, v := range rows {
			if v.Reported {
				kept = append(kept, v)
			}
		}
		rows = kept
	}
	writeJSON(w, http.StatusOK, rows)
}

func (s *Server) vulnStatus(w http.ResponseWriter, r *http.Request) {
	st, err := vulnops.GetStatus(r.Context(), s.Store, s.cfg)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, st)
}

// vulnSelf: controllo di NetDesk stesso (eseguibili del server); il risultato
// resta in memoria un'ora, fresh=1 lo ricalcola.
func (s *Server) vulnSelf(w http.ResponseWriter, r *http.Request) {
	fresh := r.URL.Query().Get("fresh") == "1"
	res, err := vulnops.Self(r.Context(), s.cfg.Vulns.GoDB, fresh)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) listPackages(w http.ResponseWriter, r *http.Request) {
	pl, err := s.Store.ListPackages(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "asset inesistente")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, pl)
}

// vulnCheck confronta i pacchetti con il database locale del server.
func (s *Server) vulnCheck(w http.ResponseWriter, r *http.Request) {
	var b struct{}
	if !decode(w, r, &b) {
		return
	}
	cs, rs, err := vulnops.Check(r.Context(), s.Store, s.cfg, actor(r))
	if errors.Is(err, vulnops.ErrNoDB) {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	manageResult(w, err, map[string]any{"check": cs, "reconcile": rs})
}
