// NetDesk - Guido Cauli <guido.cauli@gmail.com>

package collector

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"
)

// httpClient crea un client HTTP con la verifica TLS della sorgente:
// ca_file per una CA interna, insecure_tls solo per le prove.
func httpClient(src Source) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if src.CAFile != "" {
		pem, err := os.ReadFile(src.CAFile)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("nessun certificato valido in %s", src.CAFile)
		}
		tlsCfg.RootCAs = pool
	}
	if src.Insecure {
		tlsCfg.InsecureSkipVerify = true
	}
	return &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{
		TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment,
	}}, nil
}
