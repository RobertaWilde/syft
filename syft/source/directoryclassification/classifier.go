package directoryclassification

import (
	"os"
	"path/filepath"
	"sync/atomic"
)

type classifierState struct {
	policy   Policy
	rules    *ruleSet
	ruleList []Rule
}

// Classifier evaluates directory paths using an atomic immutable rule/policy
// snapshot. Concurrent ReplacePolicy and ReplaceRules calls do not mutate an
// in-flight classification.
type Classifier struct {
	current atomic.Pointer[classifierState]
}

// NewClassifier creates a classifier. When no rules are supplied, DefaultRules
// are used.
func NewClassifier(policy Policy, rules ...Rule) *Classifier {
	if len(rules) == 0 {
		rules = DefaultRules()
	}
	rules = cloneRules(rules)
	c := &Classifier{}
	c.current.Store(&classifierState{
		policy:   policy,
		rules:    compileRules(rules),
		ruleList: rules,
	})
	return c
}

// Policy returns the active policy snapshot.
func (c *Classifier) Policy() Policy {
	return c.current.Load().policy
}

// Rules returns a copy of the active rules.
func (c *Classifier) Rules() []Rule {
	return cloneRules(c.current.Load().ruleList)
}

// ReplacePolicy atomically replaces the policy while retaining active rules.
func (c *Classifier) ReplacePolicy(policy Policy) {
	state := c.current.Load()
	c.current.Store(&classifierState{
		policy:   policy,
		rules:    state.rules,
		ruleList: state.ruleList,
	})
}

// ReplaceRules atomically replaces the rule set. Empty rules restore defaults.
func (c *Classifier) ReplaceRules(rules ...Rule) {
	if len(rules) == 0 {
		rules = DefaultRules()
	}
	rules = cloneRules(rules)
	state := c.current.Load()
	c.current.Store(&classifierState{
		policy:   state.policy,
		rules:    compileRules(rules),
		ruleList: rules,
	})
}

// Classify evaluates a path without filesystem metadata or symlink resolution.
func (c *Classifier) Classify(path string) Record {
	return c.classifySignals(path, "", false)
}

// ClassifyEntry evaluates a walk entry. Symlinks are resolved so a link pointing
// at a cache or fixture directory is classified by its target as well.
func (c *Classifier) ClassifyEntry(path string, info os.FileInfo) Record {
	if info == nil || info.Mode()&os.ModeSymlink == 0 {
		return c.Classify(path)
	}

	lexicalTarget, resolvedTarget, resolveErr := ResolveSymlink(path)
	target := resolvedTarget
	if target == "" {
		target = lexicalTarget
	}
	record := c.classifySignals(path, target, true)
	record.LinkTarget = lexicalTarget
	record.RealPath = resolvedTarget
	if resolveErr != nil {
		record.Reasons = append(record.Reasons, Reason{
			Code:   "symlink.resolve-error",
			Type:   TypeUnknown,
			Scope:  "link",
			Match:  path,
			Detail: resolveErr.Error(),
		})
	}
	return record
}

func (c *Classifier) classifySignals(path, target string, isSymlink bool) Record {
	state := c.current.Load()
	reasons := state.rules.matches(splitPath(path), "path")
	if isSymlink && target != "" {
		reasons = append(reasons, state.rules.matches(splitPath(target), "target")...)
	}

	if len(reasons) == 0 {
		reasons = append(reasons, Reason{
			Code:   "default.unknown",
			Type:   TypeUnknown,
			Scope:  "path",
			Match:  filepath.Base(filepath.ToSlash(path)),
			Detail: "no directory-type rule matched",
		})
	}

	types := make([]Type, 0, len(reasons))
	for _, reason := range reasons {
		types = append(types, reason.Type)
	}
	types = uniqueTypes(types)
	included, primary, decision := state.policy.Decide(types)

	return Record{
		Path:           path,
		Symlink:        isSymlink,
		Types:          types,
		PrimaryType:    primary,
		Reasons:        dedupeReasons(reasons),
		Included:       included,
		Decision:       decision,
		PolicyRevision: state.policy.Revision,
	}
}

func dedupeReasons(reasons []Reason) []Reason {
	seen := make(map[string]struct{}, len(reasons))
	out := make([]Reason, 0, len(reasons))
	for _, reason := range reasons {
		key := reason.Scope + "\x00" + reason.Code + "\x00" + reason.Match
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, reason)
	}
	return out
}

func cloneRules(rules []Rule) []Rule {
	out := make([]Rule, len(rules))
	for i, rule := range rules {
		rule.Names = append([]string(nil), rule.Names...)
		rule.Prefixes = append([]string(nil), rule.Prefixes...)
		rule.Suffixes = append([]string(nil), rule.Suffixes...)
		rule.Tokens = append([]string(nil), rule.Tokens...)
		rule.PathSuffixes = append([][]string(nil), rule.PathSuffixes...)
		for j := range rule.PathSuffixes {
			rule.PathSuffixes[j] = append([]string(nil), rule.PathSuffixes[j]...)
		}
		out[i] = rule
	}
	return out
}
