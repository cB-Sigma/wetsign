// Package demo is the Driftwood demo: a small, pretend project-settings product that runs the wetsign gate with the
// built-in approver, so the whole flow (sign-in, enrolment, approval, retry, receipt) can be tried in a browser. Its
// three protected actions are deleting a project, adding an admin and transferring ownership of the workspace.
//
// It uses only the standard library and wetsign's own packages. Its sign-in has no password: it stands in for
// whatever sign-in a real product already runs.
package demo

import (
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/cB-Sigma/wetsign/audit"
)

// Options configure the demo. Run fills them from flags; tests build them directly.
type Options struct {
	// Origin is the URL people open the demo at. The WebAuthn relying party ID is its host name.
	Origin string
	// CoolDown is how long a new credential waits before it can approve. Zero removes the wait (demo only).
	CoolDown time.Duration
	// KeyRoots and KeyAAGUIDs switch on the hardware security-key mode. Both are needed.
	KeyRoots   *x509.CertPool
	KeyAAGUIDs []string
	// Audit receives the gate's events. Nil means JSON lines on standard output.
	Audit audit.Sink
}

// Run is the `demo` subcommand: it parses its flags, serves the demo and returns when interrupted.
func Run(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "address to listen on")
	origin := fs.String("origin", "http://localhost:8080", "URL the demo is opened at; its host name is the WebAuthn relying party ID")
	coolDown := fs.Duration("cool-down", 0, "how long a new credential waits before it can approve (0: no wait, demo only; production default 24h)")
	keyRoots := fs.String("key-roots", "", "PEM file of attestation root certificates of accepted security-key makers (with -key-aaguids)")
	keyAAGUIDs := fs.String("key-aaguids", "", "comma-separated AAGUIDs of accepted security-key models (with -key-roots)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "Usage: wetsign demo [flags]\n\nRuns the Driftwood demo, a pretend project-settings product protected by wetsign.\n\nFlags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("demo: unexpected arguments: %s", strings.Join(fs.Args(), " "))
	}
	if *coolDown < 0 {
		return errors.New("demo: -cool-down cannot be negative")
	}
	opts := Options{Origin: *origin, CoolDown: *coolDown}
	if (*keyRoots == "") != (*keyAAGUIDs == "") {
		return errors.New("demo: -key-roots and -key-aaguids go together: without both, no attestation can be verified")
	}
	if *keyRoots != "" {
		pem, err := os.ReadFile(*keyRoots)
		if err != nil {
			return fmt.Errorf("demo: -key-roots: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("demo: -key-roots holds no PEM certificate")
		}
		opts.KeyRoots = pool
		for _, a := range strings.Split(*keyAAGUIDs, ",") {
			if a = strings.TrimSpace(a); a != "" {
				opts.KeyAAGUIDs = append(opts.KeyAAGUIDs, a)
			}
		}
	}
	srv, err := New(opts)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return fmt.Errorf("demo: %w", err)
	}
	hs := &http.Server{
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ErrorLog:          slog.NewLogLogger(slog.Default().Handler(), slog.LevelWarn),
	}
	slog.Info("driftwood demo listening", "addr", ln.Addr().String(), "open", srv.origin, "cool_down", opts.CoolDown.String(),
		"hardware_keys", opts.KeyRoots != nil)
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()
	select {
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
		slog.Info("driftwood demo stopping")
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return hs.Shutdown(shut)
	}
}

// parseOrigin checks an origin and returns it without a trailing slash, with its host name.
func parseOrigin(o string) (string, string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(o), "/"))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", "", fmt.Errorf("demo: %q is not an origin such as http://localhost:8080", o)
	}
	return u.Scheme + "://" + u.Host, u.Hostname(), nil
}
