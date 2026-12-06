package commands

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/anchore/clio"
	"github.com/anchore/go-homedir"
	"github.com/spf13/cobra"

	"github.com/anchore/syft/cmd/syft/internal/options"
	"github.com/anchore/syft/syft/source/directoryclassification"
)

type directoryClassifyOptions struct {
	Classification options.DirectoryClassification `yaml:"directory-classification" json:"directory_classification" mapstructure:"directory-classification"`
	Output         string                          `yaml:"output" json:"output" mapstructure:"output"`
	Format         string                          `yaml:"format" json:"format" mapstructure:"format"`
}

func defaultDirectoryClassifyOptions() *directoryClassifyOptions {
	return &directoryClassifyOptions{
		Classification: options.DefaultDirectoryClassification(),
		Format:         "markdown",
	}
}

func (o *directoryClassifyOptions) AddFlags(flags clio.FlagSet) {
	flags.StringVarP(&o.Output, "output", "o", "write the classification table to this file instead of stdout")
	flags.StringVarP(&o.Format, "format", "f", "classification table format: markdown, csv, json")
}

// DirectoryClassify implements a standalone directory-role audit command using
// the same classifier and table applied during directory scans.
func DirectoryClassify(app clio.Application) *cobra.Command {
	opts := defaultDirectoryClassifyOptions()

	return app.SetupCommand(&cobra.Command{
		Use:   "directory-classify [PATH]",
		Short: "Classify source directories and show whether they are counted",
		Long: `Classify directories as release artifacts, build caches, or test fixtures.

The output is the required directory / type decision / inclusion table with the
rule evidence used for each decision. The same policy and table are used when
filtering directories during a Syft scan.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDirectoryClassify(cmd, opts, args[0])
		},
	}, opts)
}

func runDirectoryClassify(cmd *cobra.Command, opts *directoryClassifyOptions, target string) error {
	cfg, err := opts.Classification.Config()
	if err != nil {
		return err
	}
	if cfg == nil {
		cfg = &directoryclassification.Config{IncludeUnknown: true}
	}
	cfg.Enabled = true

	runtime, err := directoryclassification.NewRuntime(*cfg)
	if err != nil {
		return err
	}

	root, err := filepath.Abs(target)
	if err != nil {
		return fmt.Errorf("resolve directory path %q: %w", target, err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return fmt.Errorf("stat directory %q: %w", root, err)
	}
	if !info.IsDir() {
		return fmt.Errorf("classification target is not a directory: %q", root)
	}

	if err := runtime.Walk(root); err != nil {
		return fmt.Errorf("classify directory tree %q: %w", root, err)
	}

	rendered, err := directoryclassification.Render(runtime.Table, opts.Format)
	if err != nil {
		return err
	}

	if strings.TrimSpace(opts.Output) == "" {
		_, err = fmt.Fprint(cmd.OutOrStdout(), rendered)
		return err
	}

	outputPath, err := homedir.Expand(opts.Output)
	if err != nil {
		return fmt.Errorf("expand output path %q: %w", opts.Output, err)
	}
	if dir := filepath.Dir(outputPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create output directory %q: %w", dir, err)
		}
	}
	if err := os.WriteFile(outputPath, []byte(rendered), 0o644); err != nil {
		return fmt.Errorf("write classification report %q: %w", outputPath, err)
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "wrote directory classification table to %s\n", outputPath)
	return err
}
