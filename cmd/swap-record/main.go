// Command swap-record is the independent witness of a one-for-one replacement:
// it measures with its own eyes and signs what it saw, for `hinge score
// --replacement`. It decides nothing. See lode/recorder.md.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jfryman/hinge/internal/record"
)

const usage = `usage: swap-record lock|look|record HOST
       swap-record serve [ADDRESS]
SWAP_RECORD_SETTINGS names the settings file (default /etc/swap-record/settings.yaml).
Exit 0: signed. 1: no, and why; nothing is signed. 2: something is broken.`

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	path := os.Getenv("SWAP_RECORD_SETTINGS")
	if path == "" {
		path = "/etc/swap-record/settings.yaml"
	}
	set, err := record.ReadSettings(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "swap-record:", err)
		return 2
	}
	r := record.New(set)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(args) > 0 && len(args) < 3 && args[0] == "serve" {
		addr := ":8080"
		if len(args) == 2 {
			addr = args[1]
		}
		srv := &http.Server{Addr: addr, Handler: r.Serve(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second}
		go func() {
			<-ctx.Done()
			end, stop := context.WithTimeout(context.Background(), 5*time.Minute)
			defer stop()
			_ = srv.Shutdown(end)
		}()
		if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, "swap-record:", err)
			return 2
		}
		return 0
	}
	verbs := map[string]func(context.Context, string) (any, error){"lock": r.Lock, "look": r.Look, "record": r.Record}
	if len(args) != 2 || verbs[args[0]] == nil {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	out, err := verbs[args[0]](ctx, args[1])
	if err != nil {
		var no *record.No
		if errors.As(err, &no) {
			fmt.Fprintln(os.Stderr, "no:", err)
			return 1
		}
		fmt.Fprintln(os.Stderr, "swap-record:", err)
		return 2
	}
	_ = json.NewEncoder(os.Stdout).Encode(out)
	return 0
}
