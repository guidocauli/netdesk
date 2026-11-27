// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"

	"netdesk/internal/creds"
	"netdesk/internal/ipaddr"
	"netdesk/internal/vuln"
)

// SSH si collega ai server Linux e legge, in sola lettura e senza privilegi,
// sistema operativo, interfacce e pacchetti installati (dpkg o rpm): è la base
// del controllo delle vulnerabilità note.
//
// Target: uno o più host (nome, IP o host:porta) separati da virgole o spazi.
// Credenziale (kind ssh): Username; Secret = password, oppure passphrase della
// chiave se c'è Extra["key_file"] (chiave privata in formato OpenSSH/PEM).
// Senza password né chiave si usa l'agente SSH (SSH_AUTH_SOCK).
// Opzioni: port (22), timeout_s (30), parallel (8 host alla volta),
// known_hosts (file delle chiavi note; predefinito ~/.ssh/known_hosts),
// host_key ("strict", predefinito: host sconosciuti rifiutati; "accept-new":
// la chiave di un host nuovo viene aggiunta al file, una chiave cambiata è
// sempre rifiutata).
type SSH struct{}

func init() { Register(SSH{}) }

func (SSH) Kind() string { return "ssh" }

// sshScript viene passato a "sh -s" sull'host: funziona con qualsiasi shell
// di login e legge solo dati accessibili a un utente normale.
const sshScript = `LC_ALL=C; export LC_ALL
echo @@os; cat /etc/os-release 2>/dev/null
echo @@host; hostname -f 2>/dev/null || hostname 2>/dev/null || uname -n
echo @@uuid; cat /sys/class/dmi/id/product_uuid 2>/dev/null
echo @@virt; systemd-detect-virt 2>/dev/null
echo @@kernel; uname -r
echo @@link; ip -o link show 2>/dev/null
echo @@addr; ip -o addr show 2>/dev/null
echo @@dpkg
if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f '${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\t${source:Package}\t${source:Version}\n'; fi
echo @@rpm
if command -v rpm >/dev/null 2>&1 && ! command -v dpkg-query >/dev/null 2>&1; then rpm -qa --qf '%{NAME}\t%{ARCH}\t%{EPOCHNUM}:%{VERSION}-%{RELEASE}\t%{SOURCERPM}\n'; fi
echo @@end
`

const sshMaxOutput = 32 << 20

type sshOpts struct {
	port     string
	timeout  time.Duration
	parallel int
	known    string
	accept   bool
}

func sshOptions(src Source) (sshOpts, error) {
	o := sshOpts{port: "22", timeout: 30 * time.Second, parallel: 8}
	if p := src.Options["port"]; p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return o, fmt.Errorf("ssh: porta non valida %q", p)
		}
		o.port = p
	}
	if v := src.Options["timeout_s"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return o, fmt.Errorf("ssh: timeout_s non valido %q", v)
		}
		o.timeout = time.Duration(n) * time.Second
	}
	if v := src.Options["parallel"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 64 {
			return o, fmt.Errorf("ssh: parallel non valido %q (1-64)", v)
		}
		o.parallel = n
	}
	o.known = src.Options["known_hosts"]
	if o.known == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return o, errors.New("ssh: known_hosts non indicato e cartella home sconosciuta")
		}
		o.known = filepath.Join(home, ".ssh", "known_hosts")
	}
	switch src.Options["host_key"] {
	case "", "strict":
	case "accept-new":
		o.accept = true
	default:
		return o, fmt.Errorf("ssh: host_key deve essere strict o accept-new, non %q", src.Options["host_key"])
	}
	return o, nil
}

// sshAuth prepara i metodi di autenticazione dalla credenziale.
func sshAuth(cred *creds.Entry) ([]ssh.AuthMethod, func(), error) {
	if cred == nil || cred.Username == "" {
		return nil, nil, errors.New("ssh: serve una credenziale con l'utente")
	}
	if kf := cred.Extra["key_file"]; kf != "" {
		// Come OpenSSH: una chiave privata leggibile da altri non si usa.
		if st, err := os.Stat(kf); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
			return nil, nil, fmt.Errorf("ssh: la chiave %s è accessibile ad altri utenti (permessi %o): usare chmod 600", kf, st.Mode().Perm())
		}
		pem, err := os.ReadFile(kf)
		if err != nil {
			return nil, nil, fmt.Errorf("ssh: chiave: %w", err)
		}
		signer, err := ssh.ParsePrivateKey(pem)
		var pp *ssh.PassphraseMissingError
		if errors.As(err, &pp) {
			if cred.Secret == "" {
				return nil, nil, errors.New("ssh: la chiave è cifrata e manca la passphrase (segreto della credenziale)")
			}
			signer, err = ssh.ParsePrivateKeyWithPassphrase(pem, []byte(cred.Secret))
		}
		if err != nil {
			return nil, nil, fmt.Errorf("ssh: chiave %s: %w", kf, err)
		}
		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, func() {}, nil
	}
	if cred.Secret != "" {
		pw := cred.Secret
		return []ssh.AuthMethod{
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
				ans := make([]string, len(qs))
				for i := range ans {
					ans[i] = pw
				}
				return ans, nil
			}),
		}, func() {}, nil
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, errors.New("ssh: la credenziale non ha password né key_file e non c'è un agente SSH")
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, nil, fmt.Errorf("ssh: agente: %w", err)
	}
	return []ssh.AuthMethod{ssh.PublicKeysCallback(agent.NewClient(conn).Signers)}, func() { conn.Close() }, nil
}

// hostKeyCallback verifica la chiave con known_hosts; con accept-new
// registra quella di un host mai visto.
func hostKeyCallback(o sshOpts, mu *sync.Mutex) (ssh.HostKeyCallback, error) {
	if _, err := os.Stat(o.known); errors.Is(err, os.ErrNotExist) {
		if !o.accept {
			return nil, fmt.Errorf("ssh: %s non esiste (aggiungere le chiavi degli host o usare host_key: accept-new)", o.known)
		}
		if err := os.MkdirAll(filepath.Dir(o.known), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(o.known, nil, 0o600); err != nil {
			return nil, err
		}
	}
	return func(host string, remote net.Addr, key ssh.PublicKey) error {
		mu.Lock()
		defer mu.Unlock()
		check, err := knownhosts.New(o.known)
		if err != nil {
			return fmt.Errorf("known_hosts: %w", err)
		}
		err = check(host, remote, key)
		var ke *knownhosts.KeyError
		if errors.As(err, &ke) {
			if len(ke.Want) > 0 {
				return fmt.Errorf("la chiave dell'host è cambiata (%s): possibile attacco man-in-the-middle; verificare e aggiornare %s",
					ssh.FingerprintSHA256(key), o.known)
			}
			if !o.accept {
				return fmt.Errorf("host sconosciuto (chiave %s): aggiungerlo a %s o usare host_key: accept-new",
					ssh.FingerprintSHA256(key), o.known)
			}
			f, err := os.OpenFile(o.known, os.O_APPEND|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			defer f.Close()
			addrs := []string{knownhosts.Normalize(host)}
			if remote != nil && knownhosts.Normalize(remote.String()) != addrs[0] {
				addrs = append(addrs, knownhosts.Normalize(remote.String()))
			}
			_, err = fmt.Fprintln(f, knownhosts.Line(addrs, key))
			return err
		}
		return err
	}, nil
}

// Collect legge ogni host; uno non raggiungibile diventa un avviso.
func (SSH) Collect(ctx context.Context, src Source, cred *creds.Entry) (*Result, error) {
	targets := strings.FieldsFunc(src.Target, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' })
	if len(targets) == 0 {
		return nil, errors.New("ssh: nessun host in target")
	}
	o, err := sshOptions(src)
	if err != nil {
		return nil, err
	}
	auth, closeAuth, err := sshAuth(cred)
	if err != nil {
		return nil, err
	}
	defer closeAuth()
	var mu sync.Mutex
	hk, err := hostKeyCallback(o, &mu)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{User: cred.Username, Auth: auth, HostKeyCallback: hk, Timeout: o.timeout}

	type out struct {
		fa   *FoundAsset
		warn []string
		err  error
	}
	results := make([]out, len(targets))
	sem := make(chan struct{}, o.parallel)
	var wg sync.WaitGroup
	for i, t := range targets {
		if strings.HasPrefix(t, "-") {
			results[i].err = fmt.Errorf("host non valido %q", t)
			continue
		}
		wg.Add(1)
		go func(i int, t string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addr := t
			if _, _, err := net.SplitHostPort(t); err != nil {
				addr = net.JoinHostPort(strings.Trim(t, "[]"), o.port)
			}
			text, remote, err := sshRun(ctx, addr, cfg, o.timeout)
			if err != nil {
				results[i].err = err
				return
			}
			host, _, _ := net.SplitHostPort(addr)
			fa, warn := parseSSHOutput("ssh:"+src.Name+"/"+host, text, remote)
			results[i] = out{fa: fa, warn: warn}
		}(i, t)
	}
	wg.Wait()
	res := &Result{}
	for i, r := range results {
		if r.err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s: %v", targets[i], r.err))
			continue
		}
		res.Assets = append(res.Assets, *r.fa)
		for _, w := range r.warn {
			res.Warnings = append(res.Warnings, targets[i]+": "+w)
		}
	}
	if len(res.Assets) == 0 {
		return nil, fmt.Errorf("ssh: nessun host letto: %s", strings.Join(res.Warnings, "; "))
	}
	return res, nil
}

func sshRun(ctx context.Context, addr string, cfg *ssh.ClientConfig, timeout time.Duration) (string, string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout+2*time.Minute)
	defer cancel()
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetDeadline(time.Now().Add(timeout))
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		conn.Close()
		return "", "", err
	}
	conn.SetDeadline(time.Time{})
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	var stdout limitedBuffer
	stdout.max = sshMaxOutput
	var stderr bytes.Buffer
	sess.Stdin = strings.NewReader(sshScript)
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if err := sess.Run("sh -s"); err != nil {
		var ee *ssh.ExitError
		if !errors.As(err, &ee) || !strings.Contains(stdout.String(), "@@end") {
			msg := strings.TrimSpace(stderr.String())
			if msg != "" {
				return "", "", fmt.Errorf("%v: %s", err, msg)
			}
			return "", "", err
		}
	}
	if stdout.over {
		return "", "", errors.New("risposta troppo grande")
	}
	if !strings.Contains(stdout.String(), "@@end") {
		return "", "", errors.New("risposta incompleta (la shell remota è POSIX?)")
	}
	remote := ""
	if h, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		remote = h
	}
	return stdout.String(), remote, nil
}

type limitedBuffer struct {
	bytes.Buffer
	max  int
	over bool
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		b.over = true
		return len(p), nil
	}
	return b.Buffer.Write(p)
}

// parseSSHOutput interpreta l'uscita di sshScript.
func parseSSHOutput(ref, text, remoteIP string) (*FoundAsset, []string) {
	sections := map[string][]string{}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "@@") {
			cur = strings.TrimPrefix(line, "@@")
			continue
		}
		if cur != "" {
			sections[cur] = append(sections[cur], line)
		}
	}
	var warn []string
	osr := map[string]string{}
	for _, l := range sections["os"] {
		k, v, ok := strings.Cut(l, "=")
		if ok {
			osr[k] = strings.Trim(v, `"'`)
		}
	}
	fa := &FoundAsset{Ref: ref, Kind: "vm", OSName: osr["PRETTY_NAME"], OSVersion: osr["VERSION_ID"]}
	if len(sections["host"]) > 0 {
		fa.Name = strings.TrimSpace(sections["host"][0])
	}
	if fa.Name == "" {
		fa.Name = remoteIP
	}
	if len(sections["uuid"]) > 0 {
		if u := strings.ToLower(strings.TrimSpace(sections["uuid"][0])); len(u) == 36 && u != "00000000-0000-0000-0000-000000000000" {
			fa.VMUUID = u
		}
	}
	kernel := ""
	if len(sections["kernel"]) > 0 {
		kernel = strings.TrimSpace(sections["kernel"][0])
	}
	fa.Interfaces = parseIPOutput(sections["link"], sections["addr"], remoteIP)

	format := ""
	switch {
	case len(sections["dpkg"]) > 0:
		format = vuln.FormatDeb
		for _, l := range sections["dpkg"] {
			p := strings.Split(l, "\t")
			if len(p) != 6 || len(p[0]) < 2 || p[0][1] != 'i' {
				continue // solo i pacchetti installati
			}
			fp := FoundPackage{Name: p[1], Arch: p[2], Version: p[3], Source: p[4], SourceVersion: p[5]}
			if fp.Source == "" {
				fp.Source = fp.Name
			}
			if fp.SourceVersion == "" {
				fp.SourceVersion = fp.Version
			}
			fa.Packages = append(fa.Packages, fp)
		}
	case len(sections["rpm"]) > 0:
		format = vuln.FormatRPM
		for _, l := range sections["rpm"] {
			p := strings.Split(l, "\t")
			if len(p) != 4 || p[0] == "gpg-pubkey" {
				continue
			}
			fp := FoundPackage{Name: p[0], Arch: p[1], Version: p[2]}
			if src := p[3]; src != "(none)" {
				fp.Source = rpmSourceName(src)
			}
			fa.Packages = append(fa.Packages, fp)
		}
	}
	fa.PackagesKnown = format != ""
	fa.Packages = runningKernelOnly(fa.Packages, format, kernel)

	virt := ""
	if len(sections["virt"]) > 0 {
		virt = strings.TrimSpace(sections["virt"][0])
	}
	switch virt {
	case "", "none":
		fa.Kind = "physical"
		for _, p := range fa.Packages {
			if p.Name == "pve-manager" {
				fa.Kind = "hypervisor"
			}
		}
	case "lxc", "lxc-libvirt", "docker", "podman", "openvz", "systemd-nspawn", "rkt", "wsl", "proot", "pouch":
		fa.Kind = "container"
	}
	if eco, ok := vuln.EcoFor(osr["ID"], osr["VERSION_ID"]); ok && format != "" {
		if eco.Format != format {
			warn = append(warn, fmt.Sprintf("formato dei pacchetti %s inatteso per %s", format, eco.Key))
		} else {
			fa.Ecosystem = eco.Key
		}
	} else if format != "" {
		name := strings.TrimSpace(osr["ID"] + " " + osr["VERSION_ID"])
		if name == "" {
			name = "sconosciuto"
		}
		warn = append(warn, "sistema "+name+" non supportato per il controllo delle vulnerabilità")
	} else {
		warn = append(warn, "nessun gestore di pacchetti dpkg o rpm")
	}
	fa.Raw = map[string]any{"os_release": osr, "kernel": kernel, "virt": virt, "packages": len(fa.Packages)}
	return fa, warn
}

// rpmSourceName ricava il nome dal pacchetto sorgente (nome-versione-release.src.rpm).
func rpmSourceName(src string) string {
	s := strings.TrimSuffix(strings.TrimSuffix(src, ".rpm"), ".src")
	for i := 0; i < 2; i++ {
		if j := strings.LastIndexByte(s, '-'); j > 0 {
			s = s[:j]
		}
	}
	return s
}

// runningKernelOnly scarta i kernel installati ma non in uso: restano solo
// quelli del kernel avviato, se riconoscibile.
func runningKernelOnly(pkgs []FoundPackage, format, kernel string) []FoundPackage {
	if kernel == "" {
		return pkgs
	}
	drop := map[int]bool{}
	if format == vuln.FormatRPM {
		byName := map[string][]int{}
		for i, p := range pkgs {
			if p.Name == "kernel" || strings.HasPrefix(p.Name, "kernel-") {
				byName[p.Name] = append(byName[p.Name], i)
			}
		}
		for _, idx := range byName {
			if len(idx) < 2 {
				continue
			}
			match := -1
			for _, i := range idx {
				_, vr, _ := strings.Cut(pkgs[i].Version, ":")
				if vr+"."+pkgs[i].Arch == kernel || vr == kernel {
					match = i
				}
			}
			if match >= 0 {
				for _, i := range idx {
					drop[i] = i != match
				}
			}
		}
	} else {
		// Debian/Ubuntu/Proxmox: i kernel sono pacchetti diversi (linux-image-<versione>)
		// dello stesso sorgente; si tiene la versione del sorgente in uso.
		bySrc := map[string][]int{}
		running := map[string]string{}
		for i, p := range pkgs {
			if strings.HasPrefix(p.Name, "linux-") || strings.HasPrefix(p.Name, "proxmox-kernel-") || strings.HasPrefix(p.Name, "pve-kernel-") {
				bySrc[p.Source] = append(bySrc[p.Source], i)
				if strings.Contains(p.Name, kernel) {
					running[p.Source] = p.SourceVersion
				}
			}
		}
		for src, idx := range bySrc {
			rv, ok := running[src]
			if !ok {
				continue
			}
			for _, i := range idx {
				drop[i] = pkgs[i].SourceVersion != rv
			}
		}
	}
	if len(drop) == 0 {
		return pkgs
	}
	out := pkgs[:0:0]
	for i, p := range pkgs {
		if !drop[i] {
			out = append(out, p)
		}
	}
	return out
}

// parseIPOutput legge "ip -o link" e "ip -o addr".
func parseIPOutput(links, addrs []string, primary string) []FoundInterface {
	var order []string
	ifs := map[string]*FoundInterface{}
	get := func(name string) *FoundInterface {
		if ifs[name] == nil {
			ifs[name] = &FoundInterface{Name: name}
			order = append(order, name)
		}
		return ifs[name]
	}
	if a, _, err := ipaddr.Parse(primary); err == nil {
		primary = a.String()
	}
	skip := map[string]bool{}
	for _, l := range links {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		name := strings.TrimSuffix(f[1], ":")
		name, _, _ = strings.Cut(name, "@")
		for i := 2; i+1 < len(f); i++ {
			switch f[i] {
			case "link/loopback":
				skip[name] = true
			case "link/ether":
				if mac, err := net.ParseMAC(f[i+1]); err == nil {
					get(name).MAC = mac.String()
				}
			}
		}
		if !skip[name] {
			get(name)
		}
	}
	for _, l := range addrs {
		f := strings.Fields(l)
		if len(f) < 4 || (f[2] != "inet" && f[2] != "inet6") {
			continue
		}
		name, _, _ := strings.Cut(f[1], "@")
		if skip[name] || name == "lo" {
			continue
		}
		a, plen, err := ipaddr.Parse(f[3])
		if err != nil {
			continue
		}
		get(name).IPs = append(get(name).IPs, FoundIP{Addr: a, PrefixLen: plen, Primary: a.String() == primary})
	}
	var out []FoundInterface
	for _, n := range order {
		if skip[n] || n == "lo" {
			continue
		}
		if fi := ifs[n]; fi.MAC != "" || len(fi.IPs) > 0 {
			out = append(out, *fi)
		}
	}
	return out
}
