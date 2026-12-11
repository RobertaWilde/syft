package sbomsync

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/anchore/syft/internal/log"
	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// ResumableTask is a unit of generation work whose results are written through the supplied
// Builder. Tasks must be deterministic: running the same task again after an interruption must
// produce the same artifacts, which is what makes a resumed run equal to a clean one.
type ResumableTask interface {
	Name() string
	Execute(ctx context.Context, resolver file.Resolver, builder Builder) error
}

// ResumableTaskFunc adapts a plain function to a ResumableTask.
type ResumableTaskFunc struct {
	TaskName string
	Fn       func(ctx context.Context, resolver file.Resolver, builder Builder) error
}

func (t ResumableTaskFunc) Name() string { return t.TaskName }

func (t ResumableTaskFunc) Execute(ctx context.Context, resolver file.Resolver, builder Builder) error {
	return t.Fn(ctx, resolver, builder)
}

// RunnerConfig controls a resumable, concurrent generation run.
type RunnerConfig struct {
	// Checkpointer persists progress between tasks. When nil, the run is not resumable across
	// process restarts, but all in-process concurrency guarantees still apply.
	Checkpointer *Checkpointer

	// Concurrency bounds how many tasks execute simultaneously. One runs tasks inline with no
	// goroutines; zero or negative means unbounded.
	Concurrency int

	// CheckpointEvery persists after every N completed tasks. Zero defaults to one, giving the
	// finest-grained recovery (at most one task of work is redone after an interruption).
	CheckpointEvery int
}

// Runner executes tasks concurrently into one SBOM, with deterministic merging and optional
// crash recovery.
//
// Concurrency is pollution-free: every task writes through the same locked Builder, and any
// cross-task aggregation goes through Merge, which de-duplicates by content identity. Two
// goroutines (or two tools) that discover the same package can therefore never produce two copies
// or disagree about ordering. Recovery reuses the same merge path, so a resumed run converges on
// exactly the state a single uninterrupted run would have reached.
type Runner struct {
	cfg      RunnerConfig
	builder  Builder
	resolver file.Resolver

	// mu guards the bookkeeping below. The Builder's own lock guards SBOM contents, and the two
	// are never held simultaneously, eliminating any lock-ordering deadlock.
	mu sync.Mutex
	// completed is the membership set used to skip already-recovered tasks.
	completed map[string]struct{}
	// orderedNames is the canonical sorted list of completed task names, maintained with a single
	// sorted insertion per completion so a checkpoint snapshots it with no extra iteration.
	orderedNames []string
	finished     int
	// checkpointing reports whether any run through this Runner may persist state. When false the
	// hot completion path skips membership and sorted-insertion bookkeeping entirely.
	checkpointing bool

	// checkpointMu serializes checkpoint writes independently of task execution.
	checkpointMu sync.Mutex
}

// NewRunner builds a Runner. When the config carries a Checkpointer with an existing checkpoint,
// the recovered SBOM seeds the builder and its completed tasks are skipped. A corrupt checkpoint
// is reported rather than partially trusted.
func NewRunner(ctx context.Context, cfg RunnerConfig, resolver file.Resolver) (*Runner, error) {
	working := &sbom.SBOM{
		Artifacts: sbom.Artifacts{
			Packages: pkg.NewCollection(),
		},
	}

	completed := map[string]struct{}{}

	if cfg.Checkpointer != nil {
		checkpoint, err := cfg.Checkpointer.Load()
		switch {
		case err == nil:
			Merge(working, checkpoint.SBOM)
			for name := range checkpoint.CompletedTasks {
				completed[name] = struct{}{}
			}
			log.WithFields("tasks", len(completed)).Info("resumed SBOM generation from checkpoint")
		case errors.Is(err, ErrCheckpointNotFound):
			// fresh run: nothing to resume
		default:
			return nil, fmt.Errorf("unable to resume SBOM generation: %w", err)
		}
	}

	if cfg.CheckpointEvery <= 0 {
		cfg.CheckpointEvery = 1
	}

	return &Runner{
		cfg:           cfg,
		builder:       NewBuilder(working),
		resolver:      resolver,
		completed:     completed,
		orderedNames:  sortedTaskNames(completed),
		checkpointing: cfg.Checkpointer != nil,
	}, nil
}

// Run executes the given tasks, skipping any already present in a recovered checkpoint, and
// returns the resulting SBOM. A context cancellation stops scheduling new work; everything
// completed up to that point is already checkpointed and is returned to the caller.
func (r *Runner) Run(ctx context.Context, tasks []ResumableTask) (*sbom.SBOM, error) {
	pending := r.plan(tasks)

	// Concurrency of one (or a single pending task) runs inline: no goroutines, no semaphore,
	// so the resumable path adds only bookkeeping to the serial baseline.
	if r.cfg.Concurrency == 1 || len(pending) <= 1 {
		return r.runSerial(ctx, pending)
	}
	return r.runConcurrent(ctx, pending)
}

// plan returns the tasks that still need to run, de-duplicated by name and minus anything already
// recovered from a checkpoint. All bookkeeping structures are sized once here, so the per-task
// completion path performs no growing allocations.
func (r *Runner) plan(tasks []ResumableTask) []ResumableTask {
	r.mu.Lock()
	defer r.mu.Unlock()

	pending := make([]ResumableTask, 0, len(tasks))
	known := make(map[string]struct{}, len(r.completed)+len(tasks))
	for name := range r.completed {
		known[name] = struct{}{}
	}
	for _, tsk := range tasks {
		if _, exists := known[tsk.Name()]; exists {
			continue
		}
		known[tsk.Name()] = struct{}{}
		pending = append(pending, tsk)
	}

	if r.checkpointing {
		// single upfront allocation sized for every task that may complete during this run
		if needed := len(r.orderedNames) + len(pending); cap(r.orderedNames) < needed {
			grown := make([]string, len(r.orderedNames), needed)
			copy(grown, r.orderedNames)
			r.orderedNames = grown
		}
	}

	return pending
}

func (r *Runner) runSerial(ctx context.Context, pending []ResumableTask) (*sbom.SBOM, error) {
	var firstErr error
	for _, task := range pending {
		if ctx.Err() != nil {
			break
		}
		if err := task.Execute(ctx, r.resolver, r.builder); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		r.markComplete(task)
	}

	result := r.snapshot()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	return result, firstErr
}

func (r *Runner) runConcurrent(ctx context.Context, pending []ResumableTask) (*sbom.SBOM, error) {
	semaphore := make(chan struct{}, r.slotCount(len(pending)))

	var (
		wg       sync.WaitGroup
		errMu    sync.Mutex
		firstErr error
	)

	recordError := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		defer errMu.Unlock()
		if firstErr == nil {
			firstErr = err
		}
	}

	for _, tsk := range pending {
		if ctx.Err() != nil {
			break
		}

		semaphore <- struct{}{}
		if ctx.Err() != nil {
			<-semaphore
			break
		}

		wg.Add(1)
		go func(task ResumableTask) {
			defer wg.Done()
			defer func() { <-semaphore }()

			if err := task.Execute(ctx, r.resolver, r.builder); err != nil {
				recordError(err)
				return
			}
			r.markComplete(task)
		}(tsk)
	}

	wg.Wait()

	result := r.snapshot()
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if firstErr != nil {
		return result, firstErr
	}
	return result, nil
}

func (r *Runner) markComplete(task ResumableTask) {
	if !r.checkpointing {
		// no recovery state to maintain; the locked builder already guarantees correctness
		return
	}

	r.mu.Lock()
	if _, ok := r.completed[task.Name()]; ok {
		r.mu.Unlock()
		return
	}
	r.completed[task.Name()] = struct{}{}
	r.orderedNames = insertSorted(r.orderedNames, task.Name())
	r.finished++
	shouldCheckpoint := r.checkpointing && r.finished%r.cfg.CheckpointEvery == 0
	var taskNames []string
	if shouldCheckpoint {
		taskNames = append([]string(nil), r.orderedNames...)
	}
	r.mu.Unlock()

	if !shouldCheckpoint {
		return
	}

	r.checkpointMu.Lock()
	defer r.checkpointMu.Unlock()

	// take the SBOM snapshot under the builder's read lock only when a checkpoint is actually
	// being written; bookkeeping and SBOM locks are never nested
	snapshot := r.snapshot()
	if err := r.cfg.Checkpointer.Save(snapshot, taskNames); err != nil {
		log.WithFields("task", task.Name(), "error", err).Warn("failed to persist SBOM checkpoint")
	}
}

func sortedTaskNames(completed map[string]struct{}) []string {
	names := make([]string, 0, len(completed))
	for name := range completed {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// insertSorted inserts value into a sorted slice in place. The slice is pre-sized, so the common
// path only shifts elements and performs no allocation.
func insertSorted(names []string, value string) []string {
	index, found := slices.BinarySearch(names, value)
	if found {
		return names
	}
	names = append(names, "")
	copy(names[index+1:], names[index:])
	names[index] = value
	return names
}

func (r *Runner) snapshot() *sbom.SBOM {
	var result *sbom.SBOM
	r.builder.(Accessor).ReadFromSBOM(func(s *sbom.SBOM) {
		copyOfSBOM := *s
		result = &copyOfSBOM
	})
	return result
}

func (r *Runner) slotCount(pending int) int {
	if r.cfg.Concurrency > 0 {
		return r.cfg.Concurrency
	}
	if pending == 0 {
		return 1
	}
	return pending
}

// Builder returns the underlying builder for callers that need to seed extra state.
func (r *Runner) Builder() Builder {
	return r.builder
}
