package directoryclassification

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Runtime bundles the classifier and the table used during one collection.
type Runtime struct {
	Config     Config
	Classifier *Classifier
	Table      *Table
}

// NewRuntime builds a classifier and ledger from configuration.
func NewRuntime(cfg Config) (*Runtime, error) {
	policy, err := cfg.Policy()
	if err != nil {
		return nil, err
	}
	return &Runtime{
		Config:     cfg,
		Classifier: NewClassifier(policy),
		Table:      NewTable(),
	}, nil
}

// Visit is a fileresolver.PathIndexVisitor-compatible callback. It records
// every directory/symlink decision and returns SkipDir for an excluded real
// directory so traversal never enters it.
func (r *Runtime) Visit(_, path string, info os.FileInfo, walkErr error) error {
	if r == nil || walkErr != nil || info == nil {
		return nil
	}
	if !info.IsDir() && info.Mode()&os.ModeSymlink == 0 {
		return nil
	}
	record := r.Classifier.ClassifyEntry(path, info)
	r.Table.Add(record)
	if record.Included {
		return nil
	}
	if info.IsDir() {
		return fs.SkipDir
	}
	return ErrSkipEntry
}

// Walk classifies a filesystem tree with the runtime policy and applies the
// same skip decision as collection.
func (r *Runtime) Walk(root string) error {
	if r == nil {
		return nil
	}
	return WalkTree(root, r.Classifier, r.Table)
}

// WalkTree walks root, records classifications, and prunes excluded directories.
func WalkTree(root string, classifier *Classifier, table *Table) error {
	if classifier == nil {
		classifier = NewClassifier(AuditPolicy())
	}
	if table == nil {
		table = NewTable()
	}
	return filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
			return nil
		}
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil
		}
		record := classifier.ClassifyEntry(path, info)
		table.Add(record)
		if !record.Included && entry.IsDir() {
			return filepath.SkipDir
		}
		return nil
	})
}

// ErrSkipEntry signals that a non-directory entry was excluded. The directory
// indexer treats any non-SkipDir visitor error as a skipped path.
var ErrSkipEntry = errors.New("directory classification skipped entry")
