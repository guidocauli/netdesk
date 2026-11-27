package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netdesk/internal/store"
	"netdesk/internal/testseed"
)

type client struct {
	t   *testing.T
	url string
	tok string
}

func (c client) do(method, path, ctype, body string, hdr ...string) (int, map[string]any) {
	c.t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader(body))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if c.tok != "" {
		req.Header.Set("Authorization", "Bearer "+c.tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	var out map[string]any
	json.Unmarshal(b, &out)
	return resp.StatusCode, out
}

func (c client) post(path, body string) (int, map[string]any) {
	c.t.Helper()
	return c.do("POST", path, "application/json", body, "X-NetDesk-Actor", "guido")
}

func setupManage(t *testing.T, write bool) (client, *store.Store) {
	st := testseed.Seed(t)
	srv := httptest.NewServer(NewWithOptions(st, Options{Token: "tok", Web: true, Write: write}))
	t.Cleanup(srv.Close)
	return client{t: t, url: srv.URL, tok: "tok"}, st
}

func assetID(t *testing.T, st *store.Store, name string) string {
	rows, _ := st.ListAssets(context.Background(), store.AssetFilter{})
	for _, r := range rows {
		if r.Name == name {
			return r.ID
		}
	}
	t.Fatalf("asset %s assente", name)
	return ""
}

func TestManageDisabled(t *testing.T) {
	c, st := setupManage(t, false)
	id := assetID(t, st, "galaxy")
	if code, out := c.post("/api/v1/assets/"+id+"/retire", "{}"); code != 403 || !strings.Contains(out["error"].(string), "api.write") {
		t.Errorf("scrittura disattivata: %d %v", code, out)
	}
	// Le letture nuove restano disponibili.
	if code, _ := c.do("GET", "/api/v1/networks", "", ""); code != 200 {
		t.Errorf("reti: %d", code)
	}
	req, _ := http.NewRequest("GET", c.url+"/api/v1/health", nil)
	req.Header.Set("Authorization", "Bearer tok")
	resp, _ := http.DefaultClient.Do(req)
	var h map[string]any
	json.NewDecoder(resp.Body).Decode(&h)
	resp.Body.Close()
	if h["write"] != false {
		t.Errorf("health senza write=false: %v", h)
	}
}

func TestManageGuards(t *testing.T) {
	c, st := setupManage(t, true)
	id := assetID(t, st, "galaxy")
	path := "/api/v1/assets/" + id + "/edit"
	// Un form HTML da un'altra pagina: rifiutato prima di toccare i dati.
	if code, _ := c.do("POST", path, "application/x-www-form-urlencoded", "name=x"); code != 415 {
		t.Errorf("form: %d", code)
	}
	if code, _ := c.do("POST", path, "text/plain", `{"name":"x"}`); code != 415 {
		t.Errorf("text/plain: %d", code)
	}
	if code, _ := c.do("POST", path, "application/json", `{"name":"x"}`, "Origin", "https://evil.example"); code != 403 {
		t.Errorf("altra origine: %d", code)
	}
	if code, _ := c.do("POST", path, "application/json; charset=utf-8", `{"name":"x"}`, "Origin", c.url); code != 200 {
		t.Errorf("stessa origine con charset: %d", code)
	}
	// Token obbligatorio anche per scrivere.
	nt := client{t: t, url: c.url}
	if code, _ := nt.post(path, `{"name":"y"}`); code != 401 {
		t.Errorf("senza token: %d", code)
	}
	for body, want := range map[string]int{
		`{"nome":"x"}`:              400, // campo sconosciuto
		`{"name":`:                  400,
		`{"name":"a"} {"name":"b"}`: 400,
		`{"kind":"server"}`:         400, // validazione dello store
		`{"name":"` + strings.Repeat("x", 70000) + `"}`: 413,
	} {
		if code, out := c.post(path, body); code != want {
			t.Errorf("%.40s: %d (atteso %d) %v", body, code, want, out)
		}
	}
	if code, _ := c.post("/api/v1/assets/00000000-0000-0000-0000-000000000000/retire", "{}"); code != 404 {
		t.Errorf("asset inesistente: %d", code)
	}
	if code, _ := c.post("/api/v1/assets/"+id+"/merge", "{}"); code != 400 {
		t.Errorf("unione senza destinazione: %d", code)
	}
	if code, _ := c.do("GET", "/api/v1/findings?state=boh", "", ""); code != 400 {
		t.Errorf("stato non valido: %d", code)
	}
	if code, _ := c.do("PUT", path, "application/json", "{}"); code != 405 && code != 404 {
		t.Errorf("metodo sbagliato: %d", code)
	}
}

func TestManageFlow(t *testing.T) {
	c, st := setupManage(t, true)
	ctx := context.Background()
	galaxy := assetID(t, st, "galaxy")
	if code, out := c.post("/api/v1/assets/"+galaxy+"/edit", `{"name":"galaxy-prod","owner":"bioinfo","notes":"riga1\nriga2"}`); code != 200 {
		t.Fatalf("modifica: %d %v", code, out)
	}
	d, _ := st.GetAsset(ctx, galaxy)
	if d.Name != "galaxy-prod" || !d.NameLocked || d.Owner != "bioinfo" || d.Notes != "riga1\nriga2" {
		t.Errorf("dopo la modifica: %+v", d)
	}
	acts, _ := st.ListActions(ctx, 1, "")
	if !strings.HasPrefix(acts[0].Actor, "api:guido@127.0.0.1") {
		t.Errorf("attore: %q", acts[0].Actor)
	}
	// Provvisorio confermato.
	prov := assetID(t, st, "10.10.1.99")
	if code, out := c.post("/api/v1/assets/"+prov+"/confirm", `{"kind":"physical","name":"stampante"}`); code != 200 {
		t.Fatalf("conferma: %d %v", code, out)
	}
	// Accettazione con scadenza, poi revoca.
	fs, _ := st.ListFindings(ctx, store.FindingFilter{Rule: store.RuleDNSOrphan})
	if len(fs) != 1 {
		t.Fatalf("incongruenze dns_orphan: %d", len(fs))
	}
	if code, out := c.post("/api/v1/findings/"+fs[0].ID+"/accept", `{"note":"record di failover","until":"2099-01-01T00:00:00Z"}`); code != 200 {
		t.Fatalf("accettazione: %d %v", code, out)
	}
	if code, out := c.post("/api/v1/findings/"+fs[0].ID+"/accept", `{"note":"x","until":"domani"}`); code != 400 {
		t.Errorf("data non valida: %d %v", code, out)
	}
	resp := getJSON(t, c, "/api/v1/findings?state=accepted")
	if len(resp) != 1 || resp[0]["accepted"] != true {
		t.Errorf("accettate: %v", resp)
	}
	if code, _ := c.post("/api/v1/findings/"+fs[0].ID+"/unaccept", ``); code != 200 {
		t.Errorf("revoca con corpo vuoto: %d", code)
	}
	// Reti.
	code, out := c.post("/api/v1/networks", `{"cidr":"10.10.1.0/24","vlan_id":10,"name":"servizi"}`)
	if code != 200 || out["id"] == "" {
		t.Fatalf("nuova rete: %d %v", code, out)
	}
	nid := out["id"].(string)
	if code, _ := c.post("/api/v1/networks/"+nid, `{"name":"servizi interni","vlan_id":10}`); code != 200 {
		t.Errorf("modifica rete: %d", code)
	}
	nets := getJSON(t, c, "/api/v1/networks")
	if len(nets) != 1 || nets[0]["name"] != "servizi interni" || nets[0]["ips"].(float64) != 3 {
		t.Errorf("reti: %v", nets)
	}
	if code, _ := c.do("DELETE", "/api/v1/networks/"+nid, "application/json", ""); code != 200 {
		t.Errorf("eliminazione rete: %d", code)
	}
	if code, _ := c.do("DELETE", "/api/v1/networks/"+nid, "", ""); code != 415 {
		t.Errorf("eliminazione senza JSON: %d", code)
	}
	// Unione, separazione, distinti.
	web := assetID(t, st, "web <b>01</b>")
	if code, out := c.post("/api/v1/assets/"+web+"/merge", `{"into":"`+galaxy+`"}`); code != 200 {
		t.Fatalf("unione: %d %v", code, out)
	}
	d, _ = st.GetAsset(ctx, galaxy)
	if len(d.Refs) != 2 {
		t.Fatalf("riferimenti dopo l'unione: %v", d.Refs)
	}
	code, out = c.post("/api/v1/assets/"+galaxy+"/split", `{"ref":"proxmox:pve/qemu/101"}`)
	if code != 200 || out["id"] == "" {
		t.Fatalf("separazione: %d %v", code, out)
	}
	if code, _ := c.post("/api/v1/distinct", `{"a":"`+galaxy+`","b":"`+out["id"].(string)+`"}`); code != 200 {
		t.Errorf("distinti: %d", code)
	}
	if code, _ := c.post("/api/v1/assets/"+galaxy+"/retire", `{}`); code != 200 {
		t.Errorf("ritiro: %d", code)
	}
	if code, _ := c.post("/api/v1/assets/"+galaxy+"/reactivate", `{}`); code != 200 {
		t.Errorf("riattivazione: %d", code)
	}
	acts2 := getJSON(t, c, "/api/v1/actions?limit=100")
	if len(acts2) < 10 {
		t.Errorf("registro: %d voci", len(acts2))
	}
	if code, _ := c.do("GET", "/api/v1/actions?limit=0", "", ""); code != 400 {
		t.Errorf("limit fuori intervallo: %d", code)
	}
}

func getJSON(t *testing.T, c client, path string) []map[string]any {
	t.Helper()
	req, _ := http.NewRequest("GET", c.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+c.tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out []map[string]any
	b, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s: %v (%s)", path, err, bytes.TrimSpace(b))
	}
	return out
}
