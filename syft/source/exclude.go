package source

import "github.com/anchore/syft/syft/source/directoryclassification"

type ExcludeConfig struct {
	Paths                   []string
	DirectoryClassification *directoryclassification.Config `yaml:"directory-classification,omitempty" json:"directory-classification,omitempty" mapstructure:"directory-classification,omitempty"`
}

// PathExcluder is implemented by a source configured with path exclusion patterns, so the archive
// cataloger can apply the same exclusions inside the archives it extracts.
type PathExcluder interface {
	ExcludedPaths() []string
}
