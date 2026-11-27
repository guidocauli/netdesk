// Package creds gestisce le credenziali dei collettori in un file locale
// cifrato con age.
//
// NetDesk - Guido Cauli <guido.cauli@gmail.com>
//
// Due modi di sblocco:
//   - uso desktop: passphrase (age scrypt), chiesta all'avvio;
//   - modalità server: file di chiave X25519 con permessi 0600, letto senza
//     interazione; se i permessi sono più larghi l'apertura viene rifiutata.
package creds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"filippo.io/age"
)

// Entry è una credenziale di un collettore.
type Entry struct {
	Kind     string            `json:"kind"` // proxmox, vsphere, ldap, snmp, ssh, dns, opnsense, dbadmin
	Username string            `json:"username,omitempty"`
	Secret   string            `json:"secret,omitempty"` // password, token, community
	Extra    map[string]string `json:"extra,omitempty"`
}

// Vault è il contenuto decifrato del file.
type Vault struct {
	Entries map[string]Entry `json:"entries"`
}

// Names restituisce i nomi delle credenziali in ordine.
func (v *Vault) Names() []string {
	out := make([]string, 0, len(v.Entries))
	for k := range v.Entries {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Key descrive come cifrare e decifrare.
type Key struct {
	Passphrase string // uso desktop
	KeyFile    string // modalità server
}

func (k Key) parts() (age.Recipient, age.Identity, error) {
	switch {
	case k.KeyFile != "":
		if err := CheckPerms(k.KeyFile); err != nil {
			return nil, nil, err
		}
		data, err := os.ReadFile(k.KeyFile)
		if err != nil {
			return nil, nil, err
		}
		ids, err := age.ParseIdentities(bytes.NewReader(data))
		if err != nil {
			return nil, nil, fmt.Errorf("file di chiave %s: %w", k.KeyFile, err)
		}
		x, ok := ids[0].(*age.X25519Identity)
		if !ok {
			return nil, nil, errors.New("il file di chiave deve contenere un'identità X25519")
		}
		return x.Recipient(), x, nil
	case k.Passphrase != "":
		r, err := age.NewScryptRecipient(k.Passphrase)
		if err != nil {
			return nil, nil, err
		}
		id, err := age.NewScryptIdentity(k.Passphrase)
		if err != nil {
			return nil, nil, err
		}
		return r, id, nil
	}
	return nil, nil, errors.New("serve una passphrase o un file di chiave")
}

// CheckPerms rifiuta un file di chiave leggibile da altri utenti.
func CheckPerms(path string) error {
	if runtime.GOOS == "windows" {
		return nil // i permessi POSIX non si applicano; vale l'ACL del profilo utente
	}
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("permessi troppo larghi su %s (%o): servono 0600", path, st.Mode().Perm())
	}
	return nil
}

// GenerateKeyFile crea un file di chiave X25519 con permessi 0600.
func GenerateKeyFile(path string) error {
	id, err := age.GenerateX25519Identity()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = fmt.Fprintf(f, "# NetDesk - chiave delle credenziali\n# public key: %s\n%s\n", id.Recipient(), id)
	return err
}

// Load decifra il file. Un file inesistente restituisce un vault vuoto.
func Load(path string, k Key) (*Vault, error) {
	v := &Vault{Entries: map[string]Entry{}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return v, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	_, id, err := k.parts()
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(f, id)
	if err != nil {
		return nil, fmt.Errorf("decifratura di %s: %w", path, err)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return nil, err
	}
	if v.Entries == nil {
		v.Entries = map[string]Entry{}
	}
	return v, nil
}

// Save cifra e scrive il file in modo atomico, con permessi 0600.
func Save(path string, k Key, v *Vault) error {
	rcp, _, err := k.parts()
	if err != nil {
		return err
	}
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".credentials-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	w, err := age.Encrypt(tmp, rcp)
	if err != nil {
		tmp.Close()
		return err
	}
	if _, err := w.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := w.Close(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Redact restituisce una vista della credenziale senza segreti, per i log.
func (e Entry) Redact() string {
	s := e.Kind
	if e.Username != "" {
		s += " " + e.Username
	}
	if e.Secret != "" {
		s += " " + strings.Repeat("*", 8)
	}
	return s
}

// Check verifica che la chiave si possa usare (passphrase presente, oppure
// file di chiave leggibile, valido e con permessi 0600), senza aprire
// l'archivio.
func (k Key) Check() error {
	_, _, err := k.parts()
	return err
}
