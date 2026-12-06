package options

import (
	"fmt"

	"github.com/anchore/clio"
	"github.com/anchore/syft/syft/source/directoryclassification"
)

// DirectoryClassification configures source-directory role classification and
// the auditable directory decision table.
type DirectoryClassification struct {
	ExcludeTypes   []string `yaml:"exclude-types" json:"exclude_types" mapstructure:"exclude-types"`
	IncludeUnknown bool     `yaml:"include-unknown" json:"include_unknown" mapstructure:"include-unknown"`
	ReportPath     string   `yaml:"report-path" json:"report_path" mapstructure:"report-path"`
}

func DefaultDirectoryClassification() DirectoryClassification {
	return DirectoryClassification{
		IncludeUnknown: true,
	}
}

func (o *DirectoryClassification) AddFlags(flags clio.FlagSet) {
	flags.StringArrayVarP(&o.ExcludeTypes, "directory-type-exclude", "",
		"exclude source directories classified as the given type (repeatable or comma-separated: release-artifact, build-cache, test-fixture, unknown)")
	flags.BoolVarP(&o.IncludeUnknown, "directory-type-include-unknown", "",
		"include directories whose type cannot be determined")
	flags.StringVarP(&o.ReportPath, "directory-classification-report", "",
		"write the directory, type decision, inclusion result, and rationale table to this file (.md, .csv, or .json)")
}

func (o *DirectoryClassification) DescribeFields(descriptions clio.FieldDescriptionSet) {
	descriptions.Add(&o.ExcludeTypes, `directory types filtered during directory collection.
Valid values are: release-artifact, build-cache, test-fixture, unknown.
Multiple values may be provided as a list or comma-separated values.`)
	descriptions.Add(&o.IncludeUnknown, `include directories that do not match a known directory-type rule.`)
	descriptions.Add(&o.ReportPath, `write the required directory-type decision table with filtering evidence to the given path.
The extension selects markdown (.md), CSV (.csv), or JSON (.json).`)
}

func (o *DirectoryClassification) PostLoad() error {
	o.ExcludeTypes = Flatten(o.ExcludeTypes)
	seen := make(map[string]struct{}, len(o.ExcludeTypes))
	normalized := make([]string, 0, len(o.ExcludeTypes))
	for _, raw := range o.ExcludeTypes {
		typ, err := directoryclassification.ParseType(raw)
		if err != nil {
			return fmt.Errorf("invalid directory type in directory-classification.exclude-types: %w", err)
		}
		key := string(typ)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, key)
	}
	o.ExcludeTypes = normalized
	return nil
}

// Config converts CLI/config options into the collection-layer configuration.
// It returns nil when classification was not requested.
func (o DirectoryClassification) Config() (*directoryclassification.Config, error) {
	if len(o.ExcludeTypes) == 0 && o.ReportPath == "" {
		return nil, nil
	}
	excluded := make([]string, 0, len(o.ExcludeTypes))
	for _, raw := range o.ExcludeTypes {
		typ, err := directoryclassification.ParseType(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid directory type %q: %w", raw, err)
		}
		excluded = append(excluded, string(typ))
	}
	return &directoryclassification.Config{
		Enabled:        true,
		ExcludeTypes:   excluded,
		IncludeUnknown: o.IncludeUnknown,
		ReportPath:     o.ReportPath,
	}, nil
}
