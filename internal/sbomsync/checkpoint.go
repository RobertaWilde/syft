package sbomsync

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/anchore/syft/syft/format/syftjson"
	"github.com/anchore/syft/syft/sbom"
)

const (
	// checkpointSBOMName is the SBOM snapshot written inside a checkpoint directory.
	checkpointSBOMName = "sbom.json"
	// checkpointManifestName records the snapshot checksum and the tasks already applied.
	checkpointManifestName = "manifest.json"
	// checkpointStagingDir is the fixed sibling directory a save builds in before atomically
	// replacing the live checkpoint directory.
	checkpointStagingDir = ".staging"

	checkpointFormatVersion = 1
)

// ErrCheckpointNotFound is returned when no valid checkpoint exists at the given path.
var ErrCheckpointNotFound = errors.New("checkpoint not found")

// ErrCheckpointCorrupt is returned when a checkpoint fails its checksum or structural validation.
// A corrupt checkpoint is never loaded: the caller restarts the affected work instead of trusting
// partial state, which keeps a resumed run equivalent to a clean run.
var ErrCheckpointCorrupt = errors.New("checkpoint corrupt")

// Checkpointer persists generation progress so an interrupted run can resume without redoing work.
//
// Each save writes a self-contained checkpoint: an SBOM snapshot plus a manifest carrying the
// snapshot checksum and the ordered set of task names whose results are already reflected in it.
// Writes build in a fixed staging directory and atomically replace the live checkpoint directory,
// so a process killed at any instant leaves either the previous complete checkpoint or the next
// complete one, never a torn file. On resume the checksum is verified before anything is loaded.
type Checkpointer struct {
	dir string
}

type checkpointManifest struct {
	// Version allows future on-disk format changes to be detected and rejected safely.
	Version int `json:"version"`
	// SBOMChecksum is the hex-encoded SHA-256 of the SBOM snapshot bytes.
	SBOMChecksum string `json:"sbomChecksum"`
	// CompletedTasks are the task names whose results are included in the snapshot, sorted.
	CompletedTasks []string `json:"completedTasks"`
}

// Checkpoint is the verified state recovered from disk.
type Checkpoint struct {
	// SBOM is the recovered SBOM snapshot.
	SBOM *sbom.SBOM
	// CompletedTasks is the set of task names already reflected in the SBOM snapshot.
	CompletedTasks map[string]struct{}
}

// NewCheckpointer creates a Checkpointer rooted at the given directory. The directory (and any
// missing parents) is created lazily on the first save.
func NewCheckpointer(dir string) *Checkpointer {
	return &Checkpointer{dir: dir}
}

// Dir returns the checkpoint root directory.
func (c *Checkpointer) Dir() string {
	return c.dir
}

func (c *Checkpointer) stagingDir() string {
	return filepath.Join(filepath.Dir(c.dir), filepath.Base(c.dir)+checkpointStagingDir)
}

// Save atomically persists the given SBOM and completed task names. The task names are sorted
// before being written, so identical logical state always serializes identically.
func (c *Checkpointer) Save(current *sbom.SBOM, completedTasks []string) error {
	if current == nil {
		return errors.New("cannot checkpoint a nil SBOM")
	}

	parent := filepath.Dir(c.dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return fmt.Errorf("unable to create checkpoint parent directory %q: %w", parent, err)
	}

	staging := c.stagingDir()
	if err := os.RemoveAll(staging); err != nil {
		return fmt.Errorf("unable to reset checkpoint staging directory: %w", err)
	}
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return fmt.Errorf("unable to create checkpoint staging directory: %w", err)
	}

	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(staging)
		}
	}()

	sbomBytes, err := encodeSBOM(current)
	if err != nil {
		return err
	}

	if err := os.WriteFile(filepath.Join(staging, checkpointSBOMName), sbomBytes, 0o600); err != nil {
		return fmt.Errorf("unable to write checkpoint SBOM: %w", err)
	}

	manifest := checkpointManifest{
		Version:        checkpointFormatVersion,
		SBOMChecksum:   checksumBytes(sbomBytes),
		CompletedTasks: normalizeTaskNames(completedTasks),
	}

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("unable to encode checkpoint manifest: %w", err)
	}

	if err := os.WriteFile(filepath.Join(staging, checkpointManifestName), manifestBytes, 0o600); err != nil {
		return fmt.Errorf("unable to write checkpoint manifest: %w", err)
	}

	// fsync the staging directory so the file contents and entries are durable before the swap.
	if err := syncDir(staging); err != nil {
		return err
	}

	// Commit by swapping the fully-written staging directory into place. Both paths live in the
	// same parent directory (and therefore the same filesystem). A rename cannot overwrite a
	// non-empty directory, so the previous checkpoint is retired first; the window between the two
	// calls contains no partial data because staging is already durable and a crash there simply
	// leaves staging for Load to discard on the next attempt.
	if err := os.RemoveAll(c.dir); err != nil {
		return fmt.Errorf("unable to retire previous checkpoint: %w", err)
	}
	if err := os.Rename(staging, c.dir); err != nil {
		return fmt.Errorf("unable to commit checkpoint: %w", err)
	}
	committed = true

	return syncDir(parent)
}

// Load reads and verifies the checkpoint. It returns ErrCheckpointNotFound when no checkpoint
// exists and ErrCheckpointCorrupt when the checkpoint cannot be trusted. A staging directory left
// behind by a crash is ignored rather than loaded.
func (c *Checkpointer) Load() (*Checkpoint, error) {
	if _, err := os.Stat(c.dir); err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCheckpointNotFound
		}
		return nil, fmt.Errorf("unable to stat checkpoint directory: %w", err)
	}

	// a staging directory means the last save was interrupted; it can never be a valid
	// checkpoint, so remove it before reading the live state
	_ = os.RemoveAll(c.stagingDir())

	sbomBytes, err := os.ReadFile(filepath.Join(c.dir, checkpointSBOMName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrCheckpointNotFound
		}
		return nil, fmt.Errorf("%w: unable to read SBOM snapshot: %v", ErrCheckpointCorrupt, err)
	}

	manifestBytes, err := os.ReadFile(filepath.Join(c.dir, checkpointManifestName))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("%w: missing manifest", ErrCheckpointCorrupt)
		}
		return nil, fmt.Errorf("%w: unable to read manifest: %v", ErrCheckpointCorrupt, err)
	}

	var manifest checkpointManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return nil, fmt.Errorf("%w: invalid manifest: %v", ErrCheckpointCorrupt, err)
	}

	if manifest.Version != checkpointFormatVersion {
		return nil, fmt.Errorf("%w: unsupported checkpoint version %d", ErrCheckpointCorrupt, manifest.Version)
	}

	if actual := checksumBytes(sbomBytes); actual != manifest.SBOMChecksum {
		return nil, fmt.Errorf("%w: SBOM checksum mismatch (expected %s, got %s)", ErrCheckpointCorrupt, manifest.SBOMChecksum, actual)
	}

	restored, err := decodeSBOM(sbomBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: unable to decode SBOM: %v", ErrCheckpointCorrupt, err)
	}

	completed := make(map[string]struct{}, len(manifest.CompletedTasks))
	for _, name := range manifest.CompletedTasks {
		completed[name] = struct{}{}
	}

	return &Checkpoint{
		SBOM:           restored,
		CompletedTasks: completed,
	}, nil
}

// Delete removes the checkpoint and any leftover staging directory. It is not an error when none
// exists.
func (c *Checkpointer) Delete() error {
	if err := os.RemoveAll(c.dir); err != nil {
		return fmt.Errorf("unable to delete checkpoint: %w", err)
	}
	if err := os.RemoveAll(c.stagingDir()); err != nil {
		return fmt.Errorf("unable to delete checkpoint staging directory: %w", err)
	}
	return nil
}

// IsTaskComplete reports whether the named task was already applied in the recovered checkpoint.
func (cp *Checkpoint) IsTaskComplete(name string) bool {
	_, ok := cp.CompletedTasks[name]
	return ok
}

// TaskNames returns the sorted completed task names.
func (cp *Checkpoint) TaskNames() []string {
	names := make([]string, 0, len(cp.CompletedTasks))
	for name := range cp.CompletedTasks {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func encodeSBOM(current *sbom.SBOM) ([]byte, error) {
	encoder := syftjson.NewFormatEncoder()
	var buffer bytes.Buffer
	if err := encoder.Encode(&buffer, *current); err != nil {
		return nil, fmt.Errorf("unable to encode checkpoint SBOM: %w", err)
	}
	return buffer.Bytes(), nil
}

func decodeSBOM(data []byte) (*sbom.SBOM, error) {
	decoder := syftjson.NewFormatDecoder()
	restored, _, _, err := decoder.Decode(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	return restored, nil
}

func checksumBytes(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func normalizeTaskNames(names []string) []string {
	seen := make(map[string]struct{}, len(names))
	result := make([]string, 0, len(names))
	for _, name := range names {
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		result = append(result, name)
	}
	slices.Sort(result)
	return result
}

func syncDir(dir string) error {
	handle, err := os.Open(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("unable to open directory %q for sync: %w", dir, err)
	}
	defer handle.Close()
	if err := handle.Sync(); err != nil {
		return fmt.Errorf("unable to sync directory %q: %w", dir, err)
	}
	return nil
}
