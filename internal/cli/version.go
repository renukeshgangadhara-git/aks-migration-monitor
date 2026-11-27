package cli

import (
	"encoding/json"
	"fmt"

	"github.com/spf13/cobra"

	"aksmig/internal/buildinfo"
)

func newVersionCommand() *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "version",
		Short: "Print version information",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			info := buildinfo.Get()
			out := cmd.OutOrStdout()
			if asJSON {
				enc := json.NewEncoder(out)
				enc.SetIndent("", "  ")
				return enc.Encode(info)
			}
			fmt.Fprintf(out, "aksmig %s\n", info.Version)
			if info.Commit != "" {
				fmt.Fprintf(out, "  commit:   %s\n", info.Commit)
			}
			if info.Date != "" {
				fmt.Fprintf(out, "  built:    %s\n", info.Date)
			}
			fmt.Fprintf(out, "  go:       %s\n  platform: %s\n", info.GoVersion, info.Platform)
			return nil
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "print as JSON")
	return cmd
}
