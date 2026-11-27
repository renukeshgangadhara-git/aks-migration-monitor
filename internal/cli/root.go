// Package cli wires the aksmig command tree.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/spf13/cobra"

	"aksmig/internal/logging"
	"aksmig/pkg/redact"
)

// Exit codes.
const (
	ExitOK = 0
	// ExitError is a runtime or usage failure.
	ExitError = 1
	// ExitChanges is returned by --check modes when changes are pending.
	ExitChanges = 2
)

// ErrNotImplemented marks commands scheduled for a later phase.
var ErrNotImplemented = errors.New("not implemented yet")

type loggerKey struct{}

type globalOptions struct {
	logLevel  string
	logFormat string
}

// NewRootCommand builds the full command tree. Output streams are injected for testing.
func NewRootCommand(stdout, stderr io.Writer) *cobra.Command {
	opts := &globalOptions{}
	root := &cobra.Command{
		Use:   "aksmig",
		Short: "Assess and automate Kubernetes migrations to Azure Kubernetes Service",
		Long: `aksmig discovers workloads on a source cluster (EKS, GKE, on-prem, OpenShift or
older AKS) or in Git repositories, scores their AKS readiness, rewrites manifests
for AKS, generates Terraform/Bicep landing zones, plans image and data migration,
and validates the result.

Secrets are never read or written in plaintext: Secret values are dropped at
discovery and all output passes through a redaction filter.`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			logger, err := logging.New(stderr, opts.logLevel, opts.logFormat)
			if err != nil {
				return err
			}
			cmd.SetContext(context.WithValue(cmd.Context(), loggerKey{}, logger))
			return nil
		},
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().StringVar(&opts.logLevel, "log-level", "info", "log level: debug, info, warn, error")
	root.PersistentFlags().StringVar(&opts.logFormat, "log-format", "text", "log format: text, json")

	root.AddCommand(
		newVersionCommand(),
		newMonitorCommand(),
		newServeCommand(),
		newSafetyCommand(),
		stub("discover", "Inventory a live cluster or a manifest/Helm/Kustomize repository", 1),
		stub("assess", "Analyze an inventory for AKS compatibility and score readiness", 2),
		stub("transform", "Rewrite manifests and Helm values for AKS (idempotent, with diffs)", 4),
		group("iac", "Generate Terraform or Bicep for the target AKS landing zone",
			stub("generate", "Generate IaC from a target spec", 5)),
		group("images", "Plan and run container image migration to ACR",
			stub("plan", "Build an image migration plan and az acr import scripts", 6),
			stub("sync", "Import images into ACR server-side", 6)),
		group("data", "Plan stateful data migration with Velero or Azure Backup",
			stub("plan", "Generate Velero/Azure Backup manifests for PVC migration", 6)),
		group("validate", "Pre-flight and post-migration validation",
			stub("preflight", "Server-side dry-run manifests against the target AKS cluster", 7),
			stub("snapshot", "Capture workload health and metrics", 7),
			stub("compare", "Compare two snapshots and report regressions", 7)),
		group("cutover", "Plan traffic cutover and rollback",
			stub("plan", "Generate Traffic Manager / Front Door weight-shift scripts", 7)),
	)
	return root
}

// Logger returns the command's redacting logger.
func Logger(cmd *cobra.Command) *slog.Logger {
	if l, ok := cmd.Context().Value(loggerKey{}).(*slog.Logger); ok {
		return l
	}
	return slog.New(redact.NewHandler(slog.NewTextHandler(cmd.ErrOrStderr(), nil)))
}

func group(name, short string, children ...*cobra.Command) *cobra.Command {
	c := &cobra.Command{Use: name, Short: short, Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		return cmd.Help()
	}}
	c.AddCommand(children...)
	return c
}

func stub(name, short string, phase int) *cobra.Command {
	return &cobra.Command{
		Use:   name,
		Short: fmt.Sprintf("%s (phase %d)", short, phase),
		RunE: func(cmd *cobra.Command, _ []string) error {
			return fmt.Errorf("%s: %w (planned for phase %d)", cmd.CommandPath(), ErrNotImplemented, phase)
		},
	}
}

// Execute runs the CLI and returns a process exit code.
func Execute(ctx context.Context, stdout, stderr io.Writer, args []string) int {
	root := NewRootCommand(stdout, stderr)
	root.SetArgs(args)
	if err := root.ExecuteContext(ctx); err != nil {
		var ec interface{ ExitCode() int }
		fmt.Fprintln(stderr, "Error:", redact.String(err.Error()))
		if errors.As(err, &ec) {
			return ec.ExitCode()
		}
		return ExitError
	}
	return ExitOK
}
