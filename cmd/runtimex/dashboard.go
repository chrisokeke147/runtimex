package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/chrisokeke147/runtimex/internal/enforcement/identity"
	"github.com/chrisokeke147/runtimex/internal/management/dashboard"
	"github.com/chrisokeke147/runtimex/internal/persistence"
)

// cmdDashboard serves the read-only operator dashboard over the evidence log.
//
// It is control plane: it needs a control-plane key to open, and it listens on
// its own address — never the data-plane port agents reach. Because the page
// carries that key, a non-loopback address is refused unless TLS is configured.
func cmdDashboard(args []string, out io.Writer) error {
	fs := newFlagSet("dashboard", out)
	addr := fs.String("addr", "127.0.0.1:8081", "listen address (loopback unless TLS is configured)")
	dbPath := fs.String("db", "", "database holding the control-plane keys (required)")
	evidencePath := fs.String("evidence", "runtimex-evidence.log", "evidence chain log to display")
	certFile := fs.String("tls-cert", "", "TLS certificate (required for a non-loopback address)")
	keyFile := fs.String("tls-key", "", "TLS private key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if err := requireFlags("db", *dbPath); err != nil {
		return err
	}
	tls := *certFile != "" || *keyFile != ""
	if tls && (*certFile == "" || *keyFile == "") {
		return errors.New("dashboard: -tls-cert and -tls-key go together")
	}
	if !tls && !loopbackAddr(*addr) {
		return fmt.Errorf("dashboard: refusing to serve on %s without TLS: the page carries a control-plane key", *addr)
	}

	db, err := persistence.Open(*dbPath)
	if err != nil {
		return err
	}
	defer db.Close()
	srv, err := dashboard.New(dashboard.Options{
		Directory:    identity.NewDirectoryWithBackend(db.IdentityBackend()),
		EvidencePath: *evidencePath,
	})
	if err != nil {
		return err
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	scheme := "http"
	if tls {
		scheme = "https"
	}
	fmt.Fprintf(out, "RuntimeX dashboard on %s://%s (evidence %s)\n", scheme, *addr, *evidencePath)
	fmt.Fprintln(out, "Sign in with a control-plane key: runtimex admin key create ... -class control_plane")

	errCh := make(chan error, 1)
	go func() {
		var err error
		if tls {
			err = httpSrv.ListenAndServeTLS(*certFile, *keyFile)
		} else {
			err = httpSrv.ListenAndServe()
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	select {
	case err := <-errCh:
		return err
	case <-stop:
		return httpSrv.Close()
	}
}

// loopbackAddr reports whether a listen address binds only to loopback.
func loopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
