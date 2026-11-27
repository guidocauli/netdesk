// Package config legge la configurazione di NetDesk (YAML).
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"gopkg.in/yaml.v3"

	"netdesk/internal/collector"
	"netdesk/internal/correlate"
	"netdesk/internal/model"
	"netdesk/internal/vuln"
)

// Config è la configurazione completa.
type Config struct {
	Database struct {
		DSN string `yaml:"dsn"`
	} `yaml:"database"`
	Credentials struct {
		File    string `yaml:"file"`
		KeyFile string `yaml:"key_file,omitempty"` // modalità server; vuoto = passphrase
	} `yaml:"credentials"`
	Retention struct {
		ObservationDays int `yaml:"observation_days"`
	} `yaml:"retention"`
	Correlation correlate.Thresholds `yaml:"correlation"`
	Reconcile   struct {
		StaleDays int `yaml:"stale_days"`
	} `yaml:"reconcile"`
	API struct {
		Listen  string `yaml:"listen"`
		Token   string `yaml:"token,omitempty"` // bearer token; obbligatorio fuori da localhost
		TLSCert string `yaml:"tls_cert,omitempty"`
		TLSKey  string `yaml:"tls_key,omitempty"`
		// Web attiva l'interfaccia per il browser; assente = attiva.
		// Con false netdesk serve espone solo la REST API.
		Web *bool `yaml:"web,omitempty"`
		// Write attiva le funzioni di gestione via API (netdesk-gui remota).
		Write bool `yaml:"write,omitempty"`
	} `yaml:"api"`
	Vulns    Vulns              `yaml:"vulns"`
	Networks []model.Network    `yaml:"networks,omitempty"`
	Sources  []collector.Source `yaml:"sources,omitempty"`
}

// Vulns configura il controllo delle vulnerabilità note (CVE).
type Vulns struct {
	// Dir è la cartella del database locale (indice OSV).
	Dir string `yaml:"dir"`
	// Mirror: URL dell'archivio OSV o cartella con <ecosistema>/all.zip
	// (reti senza accesso a Internet). Vuoto = archivio pubblico.
	Mirror string `yaml:"mirror,omitempty"`
	// GoDB: database delle vulnerabilità di Go per "netdesk vulns self"
	// (https:// o file:// di una copia locale). Vuoto = vuln.go.dev.
	GoDB string `yaml:"go_db,omitempty"`
	// Ecosystems da scaricare anche se nessun asset li usa ancora (es. Debian:12).
	Ecosystems []string `yaml:"ecosystems,omitempty"`
	// MinSeverity e IncludeUnfixed decidono quali vulnerabilità diventano
	// incongruenze (le altre restano consultabili nell'elenco).
	MinSeverity    string `yaml:"min_severity,omitempty"`
	IncludeUnfixed bool   `yaml:"include_unfixed,omitempty"`
	// Auto: dopo ogni scansione confronta i pacchetti con il database locale,
	// se presente. Assente = attivo.
	Auto *bool `yaml:"auto,omitempty"`
}

// AutoCheck dice se il confronto va fatto dopo le scansioni.
func (v Vulns) AutoCheck() bool { return v.Auto == nil || *v.Auto }

// Dir restituisce la cartella di configurazione predefinita.
func Dir() string {
	if d := os.Getenv("NETDESK_HOME"); d != "" {
		return d
	}
	if runtime.GOOS == "linux" {
		if base, err := os.UserConfigDir(); err == nil {
			return filepath.Join(base, "netdesk")
		}
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return ".netdesk"
	}
	return filepath.Join(base, "NetDesk")
}

// Default restituisce la configurazione predefinita per l'uso locale.
func Default() *Config {
	c := &Config{}
	dir := Dir()
	c.Database.DSN = "sqlite://" + filepath.Join(dir, "netdesk.db")
	c.Credentials.File = filepath.Join(dir, "credentials.age")
	c.Retention.ObservationDays = 14
	c.Correlation = correlate.DefaultThresholds
	c.Reconcile.StaleDays = 7
	c.API.Listen = "127.0.0.1:8470"
	c.Vulns.Dir = filepath.Join(dir, "vulndb")
	return c
}

// WebEnabled dice se netdesk serve deve offrire l'interfaccia per il browser.
func (c *Config) WebEnabled() bool { return c.API.Web == nil || *c.API.Web }

// Path restituisce il percorso del file di configurazione predefinito.
func Path() string { return filepath.Join(Dir(), "netdesk.yaml") }

// Load legge il file; se non esiste restituisce la configurazione predefinita.
func Load(path string) (*Config, error) {
	c := Default()
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return nil, err
	}
	if err := yaml.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, c.Validate()
}

// Validate controlla i valori.
func (c *Config) Validate() error {
	if c.Retention.ObservationDays < 1 {
		return fmt.Errorf("retention.observation_days deve essere almeno 1")
	}
	if c.Reconcile.StaleDays < 1 {
		return fmt.Errorf("reconcile.stale_days deve essere almeno 1")
	}
	t := c.Correlation
	if !(t.Candidate > 0 && t.Candidate < t.Merge && t.Merge <= 1) {
		return fmt.Errorf("soglie di correlazione non valide: candidate %.2f, merge %.2f", t.Candidate, t.Merge)
	}
	switch c.Vulns.MinSeverity {
	case "", "critical", "high", "medium", "low", "unknown":
	default:
		return fmt.Errorf("vulns.min_severity non valido %q (critical, high, medium, low, unknown)", c.Vulns.MinSeverity)
	}
	if c.Vulns.Dir == "" {
		return errors.New("vulns.dir non può essere vuoto")
	}
	for _, e := range c.Vulns.Ecosystems {
		if k, ok := vuln.EcoByKey(e); !ok || k.Key != e {
			return fmt.Errorf("vulns.ecosystems: ecosistema non supportato %q (es. Debian:12, Ubuntu:24.04:LTS, AlmaLinux:9, Rocky Linux:9, Red Hat:enterprise_linux:9)", e)
		}
	}
	seen := map[string]bool{}
	for _, s := range c.Sources {
		if s.Name == "" || s.Kind == "" || s.Target == "" {
			return fmt.Errorf("ogni sorgente richiede name, kind e target")
		}
		if _, err := collector.Get(s.Kind); err != nil {
			return fmt.Errorf("sorgente %s: %w", s.Name, err)
		}
		if seen[s.Name] {
			return fmt.Errorf("sorgente duplicata: %s", s.Name)
		}
		seen[s.Name] = true
	}
	return nil
}

// Sample è un esempio commentato di configurazione.
const Sample = `# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# File di configurazione di esempio.

database:
  # sqlite:///percorso/netdesk.db
  # mysql://utente:password@tcp(host:3306)/netdesk
  # postgres://utente:password@host:5432/netdesk?sslmode=require
  dsn: sqlite://netdesk.db

credentials:
  file: credentials.age
  # In modalità server: file di chiave X25519 con permessi 0600
  # (crealo con "netdesk creds keygen"). Vuoto = passphrase all'avvio.
  key_file: ""

retention:
  observation_days: 14

correlation:
  merge: 0.80          # sopra: stessi asset, uniti in automatico
  candidate: 0.50      # fra le due: proposti come doppioni da decidere
  # manual_only: true  # nessuna unione automatica, solo proposte

reconcile:
  # giorni senza avvistamenti prima che un asset diventi "stale"
  stale_days: 7

vulns:
  # Database locale delle vulnerabilità (aggiornato da "netdesk vulns update").
  dir: vulndb
  # mirror: /srv/osv           # copia locale: <ecosistema>/all.zip (reti isolate)
  # go_db: file:///srv/govulndb  # per "netdesk vulns self" senza Internet
  # ecosystems: [Debian:12, AlmaLinux:9]   # da scaricare anche prima delle scansioni
  min_severity: low            # critical, high, medium, low, unknown
  include_unfixed: false       # segnala anche le CVE senza correzione della distribuzione
  # auto: false                # non confrontare i pacchetti dopo ogni scansione

api:
  listen: 127.0.0.1:8470
  token: ""
  # web: false        # solo REST API (per netdesk-gui remota o i report)
  # write: true       # gestione via API (modifiche, unioni, accettazioni)

networks:
  - cidr: 10.10.0.0/16
    name: servizi
    origin: declared

sources:
  - name: pve-cluster
    kind: proxmox
    target: https://pve01.elixirservices.lan:8006
    credential: pve-cluster
    # ca_file: /etc/netdesk/pve-ca.pem
    # insecure_tls: true

  - name: dns-interno
    kind: dns
    target: ns1.elixirservices.lan
    # credential: tsig-netdesk      # facoltativa: chiave TSIG
    options:
      zones: elixirservices.lan, 5.10.10.in-addr.arpa

  - name: lan-servizi
    kind: nmap
    target: 10.10.0.0/16
    profile: quick                  # discovery, quick, full
    options:
      timing: "3"
      max_rate: "300"
      # exclude: 10.10.0.1

  - name: freeipa
    kind: ldap
    target: ldaps://ipa01.elixirservices.lan
    credential: ldap-ro             # DN o UPN di bind; vuoto = anonimo
    # options: {flavor: ad, base_dn: "DC=cnr,DC=local"}   # vuoti = rilevati

  - name: vcenter
    kind: vsphere
    target: https://vcenter.elixirservices.lan/sdk
    credential: vsphere-ro
    enabled: false

  - name: switch
    kind: snmp
    target: 10.10.0.2, 10.10.0.3    # uno o più apparati
    credential: snmp-ro             # community v2c o utente v3
    options:
      fdb_max_macs: "8"             # porte con più MAC = uplink, niente FDB
      arp_unknown: ignore           # IP sconosciuti in ARP: non creare provvisori

  - name: arista-dc
    kind: arista                    # eAPI: management api http-commands, protocol https
    target: leaf1.dc.lan, leaf2.dc.lan, spine1.dc.lan
    credential: arista-ro           # utente in sola lettura
    options: {arp_unknown: ignore}

  - name: firewall
    kind: opnsense
    target: https://fw.elixirservices.lan
    credential: opnsense-api        # API key e secret
    options: {unknown: ignore}

  - name: server-linux
    kind: ssh                       # pacchetti installati, per i CVE
    target: galaxy01.elixirservices.lan, 10.10.5.20
    credential: ssh-inventario      # utente senza privilegi; password o key_file
    options:
      known_hosts: /var/lib/netdesk/known_hosts
      host_key: accept-new          # registra gli host nuovi; una chiave cambiata è rifiutata

  - name: dhcp-kea
    kind: dhcp
    target: http://kea.elixirservices.lan:8000/
    options: {format: kea, v6: "true", unknown: ignore}
    enabled: false
`

// NewFileContent è la configurazione di esempio con i percorsi assoluti
// nella cartella dir (database SQLite, credenziali, database vulnerabilità).
func NewFileContent(dir string) string {
	s := strings.Replace(Sample, "dsn: sqlite://netdesk.db", "dsn: sqlite://"+filepath.Join(dir, "netdesk.db"), 1)
	s = strings.Replace(s, "file: credentials.age", "file: "+filepath.Join(dir, "credentials.age"), 1)
	return strings.Replace(s, "dir: vulndb", "dir: "+filepath.Join(dir, "vulndb"), 1)
}

// SetDSN scrive la DSN del database nel file di configurazione: se il file
// non esiste lo crea dall'esempio, altrimenti cambia solo database.dsn e
// lascia il resto (commenti compresi). Il file resta leggibile solo dal
// proprietario: la DSN può contenere una password.
func SetDSN(path, dsn string) (created bool, err error) {
	return editFile(path, func(root *yaml.Node) error {
		db := mapValue(root, "database")
		if db == nil {
			db = &yaml.Node{Kind: yaml.MappingNode}
			root.Content = append([]*yaml.Node{{Kind: yaml.ScalarNode, Value: "database"}, db}, root.Content...)
		}
		if db.Kind != yaml.MappingNode {
			return errors.New("database non è una mappa")
		}
		v := mapValue(db, "dsn")
		if v == nil {
			v = &yaml.Node{Kind: yaml.ScalarNode}
			db.Content = append(db.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "dsn"}, v)
		}
		v.Kind, v.Tag, v.Value, v.Style = yaml.ScalarNode, "!!str", dsn, yaml.DoubleQuotedStyle
		return nil
	}, func(c *Config) error {
		if c.Database.DSN != dsn {
			return errors.New("scrittura della DSN non riuscita")
		}
		return nil
	})
}

// SetSource aggiunge una sorgente o sostituisce quella che si chiama
// oldName (vuoto = nuova), lasciando com'è il resto del file.
func SetSource(path, oldName string, src collector.Source) error {
	_, err := editFile(path, func(root *yaml.Node) error {
		seq, err := sourcesNode(root, true)
		if err != nil {
			return err
		}
		var n yaml.Node
		if err := n.Encode(src); err != nil {
			return err
		}
		at := -1
		for i, item := range seq.Content {
			name := ""
			if v := mapValue(item, "name"); v != nil {
				name = v.Value
			}
			if oldName != "" && name == oldName {
				at = i
			} else if name == src.Name {
				return fmt.Errorf("esiste già una sorgente %q", src.Name)
			}
		}
		switch {
		case at >= 0:
			n.HeadComment = seq.Content[at].HeadComment
			seq.Content[at] = &n
		case oldName != "":
			return fmt.Errorf("sorgente %q inesistente", oldName)
		default:
			seq.Content = append(seq.Content, &n)
		}
		return nil
	}, func(c *Config) error {
		for _, s := range c.Sources {
			if s.Name == src.Name {
				return nil
			}
		}
		return errors.New("scrittura della sorgente non riuscita")
	})
	return err
}

// SetKeyFile imposta credentials.key_file (vuoto = passphrase).
func SetKeyFile(path, keyFile string) error {
	_, err := editFile(path, func(root *yaml.Node) error {
		c := mapValue(root, "credentials")
		if c == nil {
			c = &yaml.Node{Kind: yaml.MappingNode}
			root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "credentials"}, c)
		}
		if c.Kind != yaml.MappingNode {
			return errors.New("credentials non è una mappa")
		}
		v := mapValue(c, "key_file")
		if v == nil {
			v = &yaml.Node{Kind: yaml.ScalarNode}
			c.Content = append(c.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "key_file"}, v)
		}
		v.Kind, v.Tag, v.Value, v.Style = yaml.ScalarNode, "!!str", keyFile, yaml.DoubleQuotedStyle
		return nil
	}, func(c *Config) error {
		if c.Credentials.KeyFile != keyFile {
			return errors.New("scrittura di credentials.key_file non riuscita")
		}
		return nil
	})
	return err
}

// RemoveSource toglie la sorgente name.
func RemoveSource(path, name string) error {
	_, err := editFile(path, func(root *yaml.Node) error {
		seq, err := sourcesNode(root, false)
		if err != nil {
			return err
		}
		if seq != nil {
			for i, item := range seq.Content {
				if v := mapValue(item, "name"); v != nil && v.Value == name {
					seq.Content = append(seq.Content[:i], seq.Content[i+1:]...)
					return nil
				}
			}
		}
		return fmt.Errorf("sorgente %q inesistente", name)
	}, nil)
	return err
}

func sourcesNode(root *yaml.Node, create bool) (*yaml.Node, error) {
	seq := mapValue(root, "sources")
	if seq != nil && seq.Kind == yaml.ScalarNode && (seq.Tag == "!!null" || seq.Value == "") {
		seq.Kind, seq.Tag, seq.Value = yaml.SequenceNode, "", ""
	}
	if seq == nil {
		if !create {
			return nil, nil
		}
		seq = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, &yaml.Node{Kind: yaml.ScalarNode, Value: "sources"}, seq)
	}
	if seq.Kind != yaml.SequenceNode {
		return nil, errors.New("sources non è un elenco")
	}
	seq.Style = 0 // un elenco vuoto [] diventa a blocchi
	return seq, nil
}

// editFile modifica la configurazione come albero YAML (i commenti restano),
// controlla che il risultato sia ancora una configurazione valida e la
// riscrive in modo atomico con permessi 0600. Se il file non esiste lo crea
// dal modello.
func editFile(path string, edit func(root *yaml.Node) error, verify func(*Config) error) (created bool, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		dir := filepath.Dir(path)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return false, err
		}
		data, created = []byte(NewFileContent(dir)), true
	} else if err != nil {
		return false, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if len(doc.Content) == 0 {
		doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return false, fmt.Errorf("%s: la configurazione non è una mappa YAML", path)
	}
	if err := edit(root); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return false, err
	}
	enc.Close()
	// Il risultato deve restare una configurazione valida.
	c := Default()
	if err := yaml.Unmarshal(buf.Bytes(), c); err != nil {
		return false, fmt.Errorf("%s: risultato non valido: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	if verify != nil {
		if err := verify(c); err != nil {
			return false, fmt.Errorf("%s: %w", path, err)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".netdesk-*.yaml")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(buf.Bytes()); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return created, os.Rename(tmp.Name(), path)
}

func mapValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// CredentialsFor dice dove sta l'archivio cifrato delle credenziali per la
// configurazione path, e con quale file di chiave si apre (vuoto =
// passphrase). Se la configurazione non esiste ancora vale quello che
// SetDSN scriverebbe creandola: credentials.age nella stessa cartella.
func CredentialsFor(path string) (file, keyFile string, err error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return filepath.Join(filepath.Dir(path), "credentials.age"), "", nil
	}
	c, err := Load(path)
	if err != nil {
		return "", "", err
	}
	return c.Credentials.File, c.Credentials.KeyFile, nil
}
