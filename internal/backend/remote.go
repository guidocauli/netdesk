package backend

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"netdesk/internal/collector"
	"netdesk/internal/model"
	"netdesk/internal/ops"
	"netdesk/internal/store"
	"netdesk/internal/version"
	"netdesk/internal/vulnops"
)

// MaxResponse limita la risposta dell'API (una mappa di 2000 nodi sta in pochi MB).
const MaxResponse = 64 << 20

// RemoteOptions configura la connessione a netdesk serve.
type RemoteOptions struct {
	URL     string // es. https://netdesk.elixirservices.lan:8470
	Token   string
	CAFile  string // CA aggiuntiva in PEM per certificati interni
	Timeout time.Duration
}

// Remote legge i dati dalla REST API.
type Remote struct {
	base   *url.URL
	token  string
	client *http.Client
	write  bool // dal server (health), aggiornato da Health
	actor  string
}

var (
	_ Backend = (*Local)(nil)
	_ Backend = (*Remote)(nil)
)

// ErrUnauthorized indica token mancante o errato.
var ErrUnauthorized = errors.New("token mancante o errato")

// NewRemote valida l'indirizzo e prepara il client. Il token non viene mai
// inviato in chiaro fuori dalla macchina locale.
func NewRemote(o RemoteOptions) (*Remote, error) {
	raw := strings.TrimSpace(o.URL)
	if raw == "" {
		return nil, errors.New("indirizzo del server vuoto")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("indirizzo non valido: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("schema %q non supportato: usare http o https", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("indirizzo senza host")
	}
	if u.User != nil {
		return nil, errors.New("non mettere credenziali nell'indirizzo: usare il token")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("l'indirizzo non deve avere parametri")
	}
	if p := strings.TrimRight(u.Path, "/"); p != "" {
		return nil, fmt.Errorf("indicare solo host e porta, senza percorso (%s)", u.Path)
	}
	u.Path = ""
	if u.Scheme == "http" && o.Token != "" && !isLoopback(u.Hostname()) {
		return nil, errors.New("il token viaggerebbe in chiaro: usare https per un server non locale")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = http.ProxyFromEnvironment
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.CAFile != "" {
		pem, err := os.ReadFile(o.CAFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s: nessun certificato PEM valido", o.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	tr.TLSClientConfig = tlsCfg
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	return &Remote{
		base:  u,
		token: o.Token,
		actor: User(),
		client: &http.Client{
			Transport: tr,
			Timeout:   timeout,
			// Un redirect porterebbe il token altrove: meglio fermarsi.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Describe implementa Backend.
func (r *Remote) Describe() string { return "remoto · " + r.base.Redacted() }

// Close implementa Backend.
func (r *Remote) Close() error {
	r.client.CloseIdleConnections()
	return nil
}

// get esegue GET path?q e decodifica la risposta in out.
func (r *Remote) get(ctx context.Context, path string, q url.Values, out any) error {
	return r.do(ctx, http.MethodGet, path, q, nil, out)
}

// send esegue una scrittura con corpo JSON (body nil = oggetto vuoto).
func (r *Remote) send(ctx context.Context, method, path string, body, out any) error {
	if body == nil {
		body = struct{}{}
	}
	if out == nil {
		out = &map[string]any{}
	}
	return r.do(ctx, method, path, nil, body, out)
}

func (r *Remote) do(ctx context.Context, method, path string, q url.Values, body, out any) error {
	u := *r.base
	u.Path = path
	u.RawQuery = q.Encode()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", version.Name+"-gui/"+version.Version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-NetDesk-Actor", r.actor)
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, MaxResponse+1))
	if err != nil {
		return err
	}
	if len(data) > MaxResponse {
		return fmt.Errorf("risposta oltre %d MB", MaxResponse>>20)
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(data, &e)
		switch {
		case resp.StatusCode == http.StatusUnauthorized:
			return ErrUnauthorized
		case resp.StatusCode == http.StatusNotFound && e.Error == "non trovato":
			return ErrNotFound
		case resp.StatusCode == http.StatusNotFound && method == http.MethodGet && strings.HasPrefix(path, "/api/v1/assets/"):
			return ErrNotFound
		case resp.StatusCode == http.StatusForbidden && strings.Contains(e.Error, "api.write"):
			r.write = false
			return ErrReadOnly
		case resp.StatusCode == http.StatusBadRequest && e.Error != "":
			return &store.ErrInvalid{Msg: e.Error}
		case resp.StatusCode >= 300 && resp.StatusCode < 400:
			return fmt.Errorf("il server ha risposto con un reindirizzamento (%s): controllare l'indirizzo", resp.Status)
		case e.Error != "":
			return fmt.Errorf("server: %s", e.Error)
		}
		return fmt.Errorf("server: %s", resp.Status)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("risposta non JSON (%s): l'indirizzo è davvero un server NetDesk?", ct)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("risposta non valida: %w", err)
	}
	return nil
}

// Health controlla la connessione e restituisce versione e database del server.
func (r *Remote) Health(ctx context.Context) (map[string]any, error) {
	var out map[string]any
	if err := r.get(ctx, "/api/v1/health", nil, &out); err != nil {
		return nil, err
	}
	r.write, _ = out["write"].(bool)
	return out, nil
}

// Summary implementa Backend.
func (r *Remote) Summary(ctx context.Context) (*store.Summary, error) {
	var out store.Summary
	if err := r.get(ctx, "/api/v1/summary", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListScans implementa Backend.
func (r *Remote) ListScans(ctx context.Context, limit int) ([]store.ScanRow, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(min(limit, 1000)))
	}
	var out []store.ScanRow
	return out, r.get(ctx, "/api/v1/scans", q, &out)
}

// ListAssets implementa Backend.
func (r *Remote) ListAssets(ctx context.Context, f store.AssetFilter) ([]store.AssetRow, error) {
	q := url.Values{}
	setNonEmpty(q, "kind", f.Kind)
	setNonEmpty(q, "status", f.Status)
	setNonEmpty(q, "q", f.Query)
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(min(f.Limit, 100000)))
	}
	var out []store.AssetRow
	return out, r.get(ctx, "/api/v1/assets", q, &out)
}

// GetAsset implementa Backend.
func (r *Remote) GetAsset(ctx context.Context, id string) (*store.AssetDetail, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return nil, ErrNotFound
	}
	var out store.AssetDetail
	if err := r.get(ctx, "/api/v1/assets/"+url.PathEscape(id), nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Map implementa Backend.
func (r *Remote) Map(ctx context.Context, vlan int, withVMs bool) (*store.MapGraph, error) {
	q := url.Values{}
	if vlan > 0 {
		q.Set("vlan", strconv.Itoa(vlan))
	}
	if !withVMs {
		q.Set("vms", "0")
	}
	var out store.MapGraph
	if err := r.get(ctx, "/api/v1/map", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListIPs implementa Backend.
func (r *Remote) ListIPs(ctx context.Context, f model.IPFilter) ([]store.IPRow, error) {
	q := url.Values{}
	if f.Family != 0 {
		q.Set("family", strconv.Itoa(int(f.Family)))
	}
	setNonEmpty(q, "network", f.Network)
	setNonEmpty(q, "scope", string(f.Scope))
	setNonEmpty(q, "kind", string(f.AssetKind))
	if f.IncludeLinkLocal {
		q.Set("link_local", "1")
	}
	if f.VLAN > 0 {
		q.Set("vlan", strconv.Itoa(f.VLAN))
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(min(f.Limit, 100000)))
	}
	var out []store.IPRow
	return out, r.get(ctx, "/api/v1/ips", q, &out)
}

// ListVLANs implementa Backend.
func (r *Remote) ListVLANs(ctx context.Context, vlan int) ([]store.VLANInfo, error) {
	q := url.Values{}
	if vlan > 0 {
		q.Set("vlan", strconv.Itoa(vlan))
	}
	var out []store.VLANInfo
	return out, r.get(ctx, "/api/v1/vlans", q, &out)
}

// ListVNIs implementa Backend.
func (r *Remote) ListVNIs(ctx context.Context) ([]store.VNIInfo, error) {
	var out []store.VNIInfo
	return out, r.get(ctx, "/api/v1/vxlan", nil, &out)
}

// ListFindings implementa Backend.
func (r *Remote) ListFindings(ctx context.Context, f store.FindingFilter) ([]store.FindingRow, error) {
	q := url.Values{}
	setNonEmpty(q, "state", f.State)
	setNonEmpty(q, "rule", f.Rule)
	var out []store.FindingRow
	return out, r.get(ctx, "/api/v1/findings", q, &out)
}

// ListLinks implementa Backend.
func (r *Remote) ListLinks(ctx context.Context, method string) ([]store.LinkRow, error) {
	q := url.Values{}
	setNonEmpty(q, "method", method)
	var out []store.LinkRow
	return out, r.get(ctx, "/api/v1/links", q, &out)
}

func setNonEmpty(q url.Values, k, v string) {
	if v != "" {
		q.Set(k, v)
	}
}

// ---------- Gestione ----------

// CanWrite implementa Manager.
func (r *Remote) CanWrite() bool { return r.write }

func (r *Remote) assetPath(id, action string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return "", ErrNotFound
	}
	return "/api/v1/assets/" + url.PathEscape(id) + "/" + action, nil
}

func (r *Remote) assetAction(ctx context.Context, id, action string, body any) error {
	p, err := r.assetPath(id, action)
	if err != nil {
		return err
	}
	return r.send(ctx, http.MethodPost, p, body, nil)
}

// EditAsset implementa Manager.
func (r *Remote) EditAsset(ctx context.Context, id string, p store.AssetPatch) error {
	return r.assetAction(ctx, id, "edit", p)
}

// ConfirmAsset implementa Manager.
func (r *Remote) ConfirmAsset(ctx context.Context, id, kind, name string) error {
	return r.assetAction(ctx, id, "confirm", map[string]string{"kind": kind, "name": name})
}

// Retire implementa Manager.
func (r *Remote) Retire(ctx context.Context, id string) error {
	return r.assetAction(ctx, id, "retire", nil)
}

// Reactivate implementa Manager.
func (r *Remote) Reactivate(ctx context.Context, id string) error {
	return r.assetAction(ctx, id, "reactivate", nil)
}

// Merge implementa Manager.
func (r *Remote) Merge(ctx context.Context, src, into string) error {
	return r.assetAction(ctx, src, "merge", map[string]string{"into": into})
}

// Split implementa Manager.
func (r *Remote) Split(ctx context.Context, id, ref string) (string, error) {
	p, err := r.assetPath(id, "split")
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"id"`
	}
	err = r.send(ctx, http.MethodPost, p, map[string]string{"ref": ref}, &out)
	return out.ID, err
}

// Distinct implementa Manager.
func (r *Remote) Distinct(ctx context.Context, a, b string) error {
	return r.send(ctx, http.MethodPost, "/api/v1/distinct", map[string]string{"a": a, "b": b}, nil)
}

func findingPath(id, action string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return "", ErrNotFound
	}
	return "/api/v1/findings/" + url.PathEscape(id) + "/" + action, nil
}

// Accept implementa Manager.
func (r *Remote) Accept(ctx context.Context, id, note string, until *time.Time) error {
	p, err := findingPath(id, "accept")
	if err != nil {
		return err
	}
	body := map[string]any{"note": note}
	if until != nil {
		body["until"] = until.UTC()
	}
	return r.send(ctx, http.MethodPost, p, body, nil)
}

// Unaccept implementa Manager.
func (r *Remote) Unaccept(ctx context.Context, id string) error {
	p, err := findingPath(id, "unaccept")
	if err != nil {
		return err
	}
	return r.send(ctx, http.MethodPost, p, nil, nil)
}

// Networks implementa Manager.
func (r *Remote) Networks(ctx context.Context) ([]store.NetworkRow, error) {
	var out []store.NetworkRow
	return out, r.get(ctx, "/api/v1/networks", nil, &out)
}

// CreateNetwork implementa Manager.
func (r *Remote) CreateNetwork(ctx context.Context, in store.NetworkInput) (string, error) {
	var out struct {
		ID string `json:"id"`
	}
	err := r.send(ctx, http.MethodPost, "/api/v1/networks", in, &out)
	return out.ID, err
}

func networkPath(id string) (string, error) {
	if id == "" || strings.ContainsAny(id, "/?#") {
		return "", ErrNotFound
	}
	return "/api/v1/networks/" + url.PathEscape(id), nil
}

// EditNetwork implementa Manager.
func (r *Remote) EditNetwork(ctx context.Context, id string, in store.NetworkInput) error {
	p, err := networkPath(id)
	if err != nil {
		return err
	}
	return r.send(ctx, http.MethodPost, p, in, nil)
}

// RemoveNetwork implementa Manager.
func (r *Remote) RemoveNetwork(ctx context.Context, id string) error {
	p, err := networkPath(id)
	if err != nil {
		return err
	}
	return r.send(ctx, http.MethodDelete, p, nil, nil)
}

// Actions implementa Manager.
func (r *Remote) Actions(ctx context.Context, limit int, target string) ([]store.ActionRow, error) {
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(min(limit, 10000)))
	}
	setNonEmpty(q, "target", target)
	var out []store.ActionRow
	return out, r.get(ctx, "/api/v1/actions", q, &out)
}

// ListVulns implementa Backend (tutte, come in locale).
func (r *Remote) ListVulns(ctx context.Context, f store.VulnFilter) ([]store.VulnRow, error) {
	q := url.Values{"all": {"1"}}
	setNonEmpty(q, "asset", f.AssetID)
	setNonEmpty(q, "min", f.MinSeverity)
	setNonEmpty(q, "q", f.Query)
	if f.FixableOnly {
		q.Set("fixable", "1")
	}
	if f.Limit > 0 {
		q.Set("limit", strconv.Itoa(f.Limit))
	}
	var out []store.VulnRow
	return out, r.get(ctx, "/api/v1/vulns", q, &out)
}

// ListPackages implementa Backend.
func (r *Remote) ListPackages(ctx context.Context, assetID string) (*store.PackageList, error) {
	p, err := r.assetPath(assetID, "packages")
	if err != nil {
		return nil, err
	}
	var out store.PackageList
	if err := r.get(ctx, p, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VulnStatus implementa Backend.
func (r *Remote) VulnStatus(ctx context.Context) (*vulnops.Status, error) {
	var out vulnops.Status
	if err := r.get(ctx, "/api/v1/vulns/status", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// VulnSelf implementa Backend.
func (r *Remote) VulnSelf(ctx context.Context, fresh bool) (*vulnops.SelfResult, error) {
	q := url.Values{}
	if fresh {
		q.Set("fresh", "1")
	}
	var out vulnops.SelfResult
	if err := r.get(ctx, "/api/v1/vulns/self", q, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CheckVulns implementa Manager.
func (r *Remote) CheckVulns(ctx context.Context) (*store.VulnCheckStats, error) {
	var out struct {
		Check *store.VulnCheckStats `json:"check"`
	}
	if err := r.send(ctx, http.MethodPost, "/api/v1/vulns/check", nil, &out); err != nil {
		return nil, err
	}
	return out.Check, nil
}

// ConfigPath implementa Operator: in remoto la configurazione è del server.
func (r *Remote) ConfigPath() string { return "" }

// Sources implementa Operator.
func (r *Remote) Sources(ctx context.Context) (*SourceInfo, error) {
	var out struct {
		Sources     []collector.Source `json:"sources"`
		Credentials bool               `json:"credentials"`
	}
	if err := r.get(ctx, "/api/v1/sources", nil, &out); err != nil {
		return nil, err
	}
	return &SourceInfo{Sources: out.Sources, CredsAvailable: out.Credentials}, nil
}

// jobPoll è l'intervallo fra due letture dell'avanzamento.
var jobPoll = time.Second

// Run implementa Operator: l'operazione gira sul server; qui se ne segue
// l'avanzamento, e interrompere ctx la ferma anche sul server.
func (r *Remote) Run(ctx context.Context, j Job, log ops.Logf) error {
	if !r.write {
		return ErrReadOnly
	}
	req := map[string]any{"op": j.Op}
	if len(j.Sources) > 0 {
		req["sources"] = j.Sources
	}
	if j.Adhoc != nil {
		req["adhoc"] = j.Adhoc
	}
	var started struct {
		ID string `json:"id"`
	}
	if err := r.send(ctx, http.MethodPost, "/api/v1/jobs", req, &started); err != nil {
		return err
	}
	path := "/api/v1/jobs/" + url.PathEscape(started.ID)
	next := 0
	for {
		var st struct {
			State string   `json:"state"`
			Lines []string `json:"lines"`
			Next  int      `json:"next"`
			Error string   `json:"error"`
		}
		if err := r.get(context.WithoutCancel(ctx), path, url.Values{"from": {strconv.Itoa(next)}}, &st); err != nil {
			return err
		}
		for _, l := range st.Lines {
			log("%s", l)
		}
		next = st.Next
		switch st.State {
		case "ok":
			return nil
		case "failed":
			return errors.New(st.Error)
		case "canceled":
			return context.Canceled
		}
		select {
		case <-ctx.Done():
			// Si ferma sul server e si aspetta che lo confermi.
			r.send(context.WithoutCancel(ctx), http.MethodPost, path+"/cancel", map[string]any{}, nil)
			ctx = context.WithoutCancel(ctx)
		case <-time.After(jobPoll):
		}
	}
}
