// Command wetsign runs the gate in front of an application.
//
//	wetsign proxy -config wetsign.yaml        the gate is the reverse proxy in front of the application
//	wetsign authorizer -config wetsign.yaml   Envoy or Traefik consult the gate
//	wetsign engine -config -                  the gate as a local service, started by a library (the Node module)
//	wetsign demo                              Driftwood, a small pretend product to try it on
//	wetsign keygen -out key.pem               an Ed25519 key for receipts or signed hops
//	wetsign verify-receipt -keys URL|file     checks a receipt read from standard input
//	wetsign version
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cB-Sigma/wetsign/internal/config"
	"github.com/cB-Sigma/wetsign/internal/demo"
	"github.com/cB-Sigma/wetsign/receipt"
)

var version = "dev"

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "wetsign:", err)
		os.Exit(1)
	}
}

func usage() error {
	return errors.New("usage: wetsign proxy|authorizer -config FILE | engine -config FILE|- | demo | keygen -out FILE | verify-receipt -keys URL|FILE | version")
}

func run(args []string) error {
	if len(args) == 0 {
		return usage()
	}
	switch args[0] {
	case "version", "-version", "--version":
		fmt.Println(version)
		return nil
	case "demo":
		return demo.Run(args[1:])
	case "proxy", "authorizer":
		return serve(args[0], args[1:])
	case "engine":
		return runEngine(args[1:])
	case "keygen":
		return keygen(args[1:])
	case "verify-receipt":
		return verifyReceipt(args[1:])
	}
	return usage()
}

func serve(mode string, args []string) error {
	fs := flag.NewFlagSet(mode, flag.ContinueOnError)
	path := fs.String("config", "/etc/wetsign/config.yaml", "configuration file")
	check := fs.Bool("check", false, "check the configuration and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	f, err := config.Load(*path)
	if err != nil {
		return err
	}
	if f.Mode != mode {
		return fmt.Errorf("the configuration says mode %q but the command is %q", f.Mode, mode)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv, err := config.Build(ctx, f, log)
	if err != nil {
		return err
	}
	defer srv.Close()
	if *check {
		fmt.Println("configuration ok")
		return nil
	}
	servers := []*http.Server{{Addr: srv.PublicListen, Handler: srv.Public, ReadHeaderTimeout: 10 * time.Second}}
	if srv.Check != nil {
		servers = append(servers, &http.Server{Addr: srv.CheckListen, Handler: srv.Check, ReadHeaderTimeout: 10 * time.Second})
	}
	errc := make(chan error, len(servers))
	for _, s := range servers {
		log.Info("listening", "addr", s.Addr, "mode", mode, "version", version)
		go func() { errc <- s.ListenAndServe() }()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	return nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the private key to (PKCS#8 PEM, owner-only)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	return pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func verifyReceipt(args []string) error {
	fs := flag.NewFlagSet("verify-receipt", flag.ContinueOnError)
	src := fs.String("keys", "", "the gate's keys: a URL ({prefix}keys) or a file holding that JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *src == "" {
		return errors.New("verify-receipt: -keys is required")
	}
	var raw []byte
	var err error
	if strings.HasPrefix(*src, "http://") || strings.HasPrefix(*src, "https://") {
		c := &http.Client{Timeout: 10 * time.Second}
		req, rerr := http.NewRequestWithContext(context.Background(), http.MethodGet, *src, nil)
		if rerr != nil {
			return rerr
		}
		res, gerr := c.Do(req)
		if gerr != nil {
			return gerr
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK {
			return fmt.Errorf("keys: HTTP %d", res.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(res.Body, 1<<20))
	} else {
		raw, err = os.ReadFile(*src)
	}
	if err != nil {
		return err
	}
	var set struct {
		Keys []receipt.JWK `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return errors.New("keys: not a JWK set")
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err != nil {
		return err
	}
	var sig []receipt.JWK
	for _, k := range set.Keys {
		if k.Use == "sig" {
			sig = append(sig, k)
		}
	}
	r, err := receipt.Verify(strings.TrimSpace(string(in)), sig)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// runEngine starts the gate as a local service for a library in another language. The library writes the
// configuration as one line of JSON (which is YAML) to standard input, passes the shared secret in WETSIGN_ENGINE_SECRET, and reads
// the first line of standard output to learn the address; every later line is an audit event.
func runEngine(args []string) error {
	fs := flag.NewFlagSet("engine", flag.ContinueOnError)
	path := fs.String("config", "-", "configuration file, or - for standard input")
	if err := fs.Parse(args); err != nil {
		return err
	}
	var raw []byte
	var err error
	stdin := bufio.NewReaderSize(os.Stdin, 1<<20)
	if *path == "-" {
		// One line of JSON. Standard input then stays open for as long as the application lives.
		raw, err = stdin.ReadBytes('\n')
		if errors.Is(err, io.EOF) && len(raw) > 0 {
			err = nil
		}
	} else {
		raw, err = os.ReadFile(*path) //nolint:gosec // the configuration file the operator names
	}
	if err != nil {
		return err
	}
	f, err := config.Parse(raw)
	if err != nil {
		return err
	}
	if f.Mode != "engine" {
		return fmt.Errorf("the configuration says mode %q but the command is \"engine\"", f.Mode)
	}
	f.EngineSecret = os.Getenv("WETSIGN_ENGINE_SECRET")
	_ = os.Unsetenv("WETSIGN_ENGINE_SECRET")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	srv, err := config.Build(ctx, f, log)
	if err != nil {
		return err
	}
	defer srv.Close()
	host, _, err := net.SplitHostPort(srv.PublicListen)
	if ip := net.ParseIP(host); err != nil || (host != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return errors.New("the engine listens on the loopback interface only: it believes whoever holds its secret")
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", srv.PublicListen)
	if err != nil {
		return err
	}
	ready, _ := json.Marshal(map[string]string{"event": "wetsign.engine.ready", "listen": ln.Addr().String(), "version": version})
	fmt.Println(string(ready))
	hs := &http.Server{Handler: srv.Public, ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	// The engine lives and dies with the application that started it: when its standard input closes, it stops.
	gone := make(chan struct{})
	if *path == "-" {
		go func() { _, _ = io.Copy(io.Discard, stdin); close(gone) }()
	}
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	case <-gone:
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return hs.Shutdown(shut)
}
