package main

import (
	"context"
	"crypto/fips140"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"io"
	"net/http"
	"os"
	"runtime"
	"runtime/debug"
	"time"
)

type guard struct {
	base   http.RoundTripper
	row    map[string]any
	target string
	count  int
}

func (g *guard) RoundTrip(r *http.Request) (*http.Response, error) {
	if g.count > 0 {
		g.row["suppressed_followup"] = true
		return nil, errors.New("request_budget_exhausted")
	}
	if r.URL.String() != g.target || r.Method != "POST" {
		return nil, errors.New("request_scope")
	}
	b, _ := io.ReadAll(r.Body)
	r.Body.Close()
	var body map[string]any
	json.Unmarshal(b, &body)
	if body["method"] != "server/discover" {
		return nil, errors.New("protocol_scope")
	}
	r.Body = io.NopCloser(bytesReader(b))
	g.count++
	g.row["request"] = map[string]any{"method": r.Method, "body": body, "protocol_header": r.Header.Get("Mcp-Protocol-Version"), "method_header": r.Header.Get("Mcp-Method")}
	res, err := g.base.RoundTrip(r)
	if err != nil {
		g.row["first_transport_error"] = err.Error()
		g.row["error_chain"] = []string{err.Error()}
	}
	if res != nil {
		g.row["status"] = res.StatusCode
		if t := res.TLS; t != nil {
			sum := sha256.Sum256(t.PeerCertificates[0].Raw)
			g.row["tls"] = map[string]any{"version": tls.VersionName(t.Version), "cipher": tls.CipherSuiteName(t.CipherSuite), "alpn": t.NegotiatedProtocol, "session_reused": t.DidResume, "certificate_verified": len(t.VerifiedChains) > 0, "certificate_sha256": hex.EncodeToString(sum[:]), "sni": t.ServerName}
		}
	}
	return res, err
}

type reader struct{ b []byte }

func (r *reader) Read(p []byte) (int, error) {
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	return n, nil
}
func bytesReader(b []byte) io.Reader { return &reader{b} }
func main() {
	target := flag.String("url", "", "target")
	ca := flag.String("ca", "", "owned CA")
	classical := flag.Bool("classical-only", false, "owned negative control")
	flag.Parse()
	row := map[string]any{"client": "mcp-go", "kind": "actual_sdk_request", "go": runtime.Version(), "url": *target, "fips140_enabled": fips140.Enabled(), "godebug": os.Getenv("GODEBUG"), "application_complete": false}
	if b, ok := debug.ReadBuildInfo(); ok {
		row["build_info"] = b
	}
	cfg := &tls.Config{}
	if *ca != "" {
		pem, e := os.ReadFile(*ca)
		if e != nil {
			panic(e)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			panic("bad CA")
		}
		cfg.RootCAs = pool
	}
	if *classical {
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		row["tls_policy"] = "explicit P256 negative-control policy"
	} else {
		row["tls_policy"] = "Go runtime defaults"
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = cfg
	g := &guard{base: tr, row: row, target: *target}
	hc := &http.Client{Transport: g, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c := mcp.NewClient(&mcp.Implementation{Name: "pki-pqc-readonly-v2", Version: "0.1"}, nil)
	session, err := c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: *target, HTTPClient: hc}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		row["error"] = err.Error()
	} else {
		row["application_complete"] = true
		row["initialize_result"] = session.InitializeResult()
		session.Close()
	}
	tr.CloseIdleConnections()
	row["request_count"] = g.count
	json.NewEncoder(os.Stdout).Encode(row)
}
