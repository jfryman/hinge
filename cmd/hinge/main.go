// Command hinge computes a risk tier for a merge request or pull request
// from facts it fetches itself.
package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/jfryman/hinge/internal/cli"
	"github.com/jfryman/hinge/internal/telemetry"
)

func main() { os.Exit(run()) }

func run() int {
	ctx := context.Background()
	// Off unless OTEL_EXPORTER_OTLP_(TRACES_)ENDPOINT is set.
	shutdown, err := telemetry.Setup(ctx, cli.Version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "hinge: telemetry disabled:", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		_ = shutdown(sctx)
	}()
	return cli.Run(ctx, os.Args[1:], cli.Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Getenv: os.Getenv})
}
