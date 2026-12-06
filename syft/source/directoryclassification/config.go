package directoryclassification

import "fmt"

// Config is the user-facing configuration for directory classification.
type Config struct {
	Enabled        bool     `yaml:"enabled" json:"enabled" mapstructure:"enabled"`
	ExcludeTypes   []string `yaml:"exclude-types" json:"exclude_types" mapstructure:"exclude-types"`
	IncludeUnknown bool     `yaml:"include-unknown" json:"include_unknown" mapstructure:"include-unknown"`
	ReportPath     string   `yaml:"report-path" json:"report_path,omitempty" mapstructure:"report-path"`
}

// DefaultConfig returns the recommended noise-reduction configuration.
func DefaultConfig() Config {
	return Config{
		Enabled:        true,
		ExcludeTypes:   []string{string(TypeBuildCache), string(TypeTestFixture)},
		IncludeUnknown: true,
	}
}

// Active reports whether classification should run during collection. A report
// request alone enables audit-style classification.
func (c Config) Active() bool {
	return c.Enabled || c.ReportPath != "" || len(c.ExcludeTypes) > 0
}

// Policy parses and validates the configured excluded types.
func (c Config) Policy() (Policy, error) {
	excluded := make([]Type, 0, len(c.ExcludeTypes))
	for _, raw := range c.ExcludeTypes {
		typ, err := ParseType(raw)
		if err != nil {
			return Policy{}, fmt.Errorf("invalid directory classification type %q: %w", raw, err)
		}
		excluded = append(excluded, typ)
	}
	return NewPolicy(excluded, c.IncludeUnknown), nil
}
