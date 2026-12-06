package commands

import (
	"fmt"

	"github.com/anchore/go-homedir"
	"github.com/anchore/syft/cmd/syft/internal/options"
	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/source"
	"github.com/anchore/syft/syft/source/directoryclassification"
)

type directoryClassificationTableSource interface {
	DirectoryClassificationTable() *directoryclassification.Table
}

func writeDirectoryClassificationReport(opts options.DirectoryClassification, src source.Source) error {
	if opts.ReportPath == "" {
		return nil
	}

	reporter, ok := src.(directoryClassificationTableSource)
	if !ok {
		return fmt.Errorf("directory classification report requires a directory source, got %T", src)
	}
	table := reporter.DirectoryClassificationTable()
	if table == nil {
		return fmt.Errorf("directory classification table was not collected")
	}

	reportPath, err := homedir.Expand(opts.ReportPath)
	if err != nil {
		return fmt.Errorf("expand directory classification report path %q: %w", opts.ReportPath, err)
	}
	if err := directoryclassification.WriteReport(reportPath, table); err != nil {
		return err
	}

	stats := table.Stats()
	log.Infof("wrote directory classification table to %s: %d directories, %d included, %d excluded",
		reportPath, stats.Total, stats.Included, stats.Excluded)
	return nil
}
