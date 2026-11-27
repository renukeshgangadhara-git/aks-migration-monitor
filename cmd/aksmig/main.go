// Command aksmig assesses and automates Kubernetes migrations to AKS.
package main

import (
	"context"
	"os"
	"os/signal"

	"aksmig/internal/cli"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := cli.Execute(ctx, os.Stdout, os.Stderr, os.Args[1:])
	stop()
	os.Exit(code)
}
