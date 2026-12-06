package directoryclassification

// Policy determines which classified directory types are counted.
type Policy struct {
	Revision       uint64        `json:"revision"`
	ExcludedTypes  map[Type]bool `json:"excluded_types"`
	IncludeUnknown bool          `json:"include_unknown"`
}

// DefaultPolicy excludes build caches and test fixtures while retaining release
// artifacts and directories whose role is unknown.
func DefaultPolicy() Policy {
	return NewPolicy([]Type{TypeBuildCache, TypeTestFixture}, true)
}

// AuditPolicy classifies every directory but does not exclude any type.
func AuditPolicy() Policy {
	return NewPolicy(nil, true)
}

// NewPolicy creates an immutable-looking policy value. The map is owned by the
// returned value and should not be mutated after passing it to a Classifier.
func NewPolicy(excluded []Type, includeUnknown bool) Policy {
	policy := Policy{
		Revision:       1,
		ExcludedTypes:  make(map[Type]bool, len(excluded)),
		IncludeUnknown: includeUnknown,
	}
	for _, typ := range excluded {
		if typ == "" {
			continue
		}
		policy.ExcludedTypes[typ] = true
	}
	return policy
}

// Excludes reports whether one type is filtered out.
func (p Policy) Excludes(typ Type) bool {
	if typ == TypeUnknown {
		return !p.IncludeUnknown || p.ExcludedTypes[TypeUnknown]
	}
	return p.ExcludedTypes[typ]
}

// Decide applies the policy to all types inferred for one directory. A match
// against any excluded type causes the row to be excluded.
func (p Policy) Decide(types []Type) (bool, Type, Decision) {
	unique := uniqueTypes(types)
	if len(unique) == 0 {
		unique = []Type{TypeUnknown}
	}

	var driving Type
	for _, typ := range unique {
		if p.Excludes(typ) && typeRank(typ) >= typeRank(driving) {
			driving = typ
		}
	}
	if driving != "" {
		return false, driving, DecisionExclude
	}

	primary := unique[0]
	for _, typ := range unique[1:] {
		if typeRank(typ) > typeRank(primary) {
			primary = typ
		}
	}
	if primary == TypeUnknown && !p.IncludeUnknown {
		return false, TypeUnknown, DecisionExclude
	}
	return true, primary, DecisionInclude
}
