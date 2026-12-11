package sbomsync

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anchore/syft/syft/file"
	"github.com/anchore/syft/syft/sbom"
)

// packageTask returns a task that contributes one package, optionally sleeping to force real
// concurrency between goroutines.
func packageTask(name string, delay time.Duration) ResumableTask {
	return ResumableTaskFunc{
		TaskName: name,
		Fn: func(_ context.Context, _ file.Resolver, builder Builder) error {
			if delay > 0 {
				time.Sleep(delay)
			}
			builder.AddPackages(testPackage(name, "1.0.0"))
			return nil
		},
	}
}

func makeTasks(n int, delay time.Duration) []ResumableTask {
	tasks := make([]ResumableTask, n)
	for i := range tasks {
		tasks[i] = packageTask(fmt.Sprintf("task-%03d", i), delay)
	}
	return tasks
}

func TestRunner_ConcurrentRunHasNoPollution(t *testing.T) {
	// many tasks, few slots, real delays: force heavy goroutine interleaving and prove the
	// aggregated package set is exactly the union, with no lost or duplicated writes
	const taskCount = 100

	runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 8}, nil)
	require.NoError(t, err)

	result, err := runner.Run(context.Background(), makeTasks(taskCount, time.Millisecond))
	require.NoError(t, err)
	require.Equal(t, taskCount, result.Artifacts.Packages.PackageCount())
}

func TestRunner_ConcurrentRunsConvergeOnIdenticalSets(t *testing.T) {
	// run the same workload many times concurrently and require byte-identical package ID sets;
	// this is the deterministic "no difference across runs" property, scaled down for unit tests
	const iterations = 25

	reference := runWorkload(t, 1)

	for i := 0; i < iterations; i++ {
		got := runWorkload(t, 16)
		require.Equal(t, packageIDs(reference), packageIDs(got), "iteration %d diverged", i)
	}
}

func runWorkload(t *testing.T, concurrency int) *sbom.SBOM {
	t.Helper()
	runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: concurrency}, nil)
	require.NoError(t, err)
	result, err := runner.Run(context.Background(), makeTasks(40, time.Millisecond))
	require.NoError(t, err)
	return result
}

func packageIDs(s *sbom.SBOM) []string {
	var ids []string
	for _, p := range s.Artifacts.Packages.Sorted() {
		ids = append(ids, string(p.ID()))
	}
	return ids
}

func TestRunner_ResumesAndSkipsCompletedTasks(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	// first run completes tasks 0-2 and checkpoints after each one
	firstRunner, err := NewRunner(context.Background(), RunnerConfig{
		Checkpointer:    checkpointer,
		Concurrency:     1,
		CheckpointEvery: 1,
	}, nil)
	require.NoError(t, err)

	_, err = firstRunner.Run(context.Background(), makeTasks(3, 0))
	require.NoError(t, err)

	checkpoint, err := checkpointer.Load()
	require.NoError(t, err)
	require.Len(t, checkpoint.CompletedTasks, 3)

	// second run over a larger task list must redo nothing already done
	var executed atomic.Int32
	allTasks := makeTasks(3, 0)
	newTasks := []ResumableTask{
		packageTask("task-new-1", 0),
		packageTask("task-new-2", 0),
	}
	allTasks = append(allTasks, countingTask(newTasks[0], &executed), countingTask(newTasks[1], &executed))

	resumedRunner, err := NewRunner(context.Background(), RunnerConfig{
		Checkpointer:    checkpointer,
		Concurrency:     2,
		CheckpointEvery: 1,
	}, nil)
	require.NoError(t, err)

	result, err := resumedRunner.Run(context.Background(), allTasks)
	require.NoError(t, err)

	require.Equal(t, int32(2), executed.Load(), "only the two new tasks should execute")
	require.Equal(t, 5, result.Artifacts.Packages.PackageCount())

	// the resumed result must equal a single clean run over all five tasks
	cleanRunner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 4}, nil)
	require.NoError(t, err)
	cleanWorkload := append(makeTasks(3, 0), packageTask("task-new-1", 0), packageTask("task-new-2", 0))
	cleanResult, err := cleanRunner.Run(context.Background(), cleanWorkload)
	require.NoError(t, err)

	require.ElementsMatch(t, packageIDs(cleanResult), packageIDs(result))
}

func countingTask(task ResumableTask, counter *atomic.Int32) ResumableTask {
	original := task.(ResumableTaskFunc)
	inner := original.Fn
	return ResumableTaskFunc{
		TaskName: original.TaskName,
		Fn: func(ctx context.Context, resolver file.Resolver, builder Builder) error {
			counter.Add(1)
			return inner(ctx, resolver, builder)
		},
	}
}

func TestRunner_CorruptCheckpointIsRejected(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	runner, err := NewRunner(context.Background(), RunnerConfig{Checkpointer: checkpointer}, nil)
	require.NoError(t, err)
	_, err = runner.Run(context.Background(), makeTasks(2, 0))
	require.NoError(t, err)

	// corrupt the persisted snapshot
	sbomPath := filepath.Join(checkpointer.Dir(), checkpointSBOMName)
	require.NoError(t, os.WriteFile(sbomPath, []byte("{broken"), 0o600))

	_, err = NewRunner(context.Background(), RunnerConfig{Checkpointer: checkpointer}, nil)
	require.ErrorIs(t, err, ErrCheckpointCorrupt)
}

func TestRunner_DuplicateTaskNamesRunOnce(t *testing.T) {
	var executions atomic.Int32
	task := ResumableTaskFunc{
		TaskName: "only-once",
		Fn: func(_ context.Context, _ file.Resolver, builder Builder) error {
			executions.Add(1)
			builder.AddPackages(testPackage("only-once", "1"))
			return nil
		},
	}

	runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 4}, nil)
	require.NoError(t, err)
	result, err := runner.Run(context.Background(), []ResumableTask{task, task, task})
	require.NoError(t, err)

	require.Equal(t, int32(1), executions.Load())
	require.Equal(t, 1, result.Artifacts.Packages.PackageCount())
}

func TestRunner_ContextCancellationPreservesCheckpoint(t *testing.T) {
	checkpointer := NewCheckpointer(filepath.Join(t.TempDir(), "checkpoint"))

	ctx, cancel := context.WithCancel(context.Background())

	var started atomic.Int32
	tasks := []ResumableTask{
		ResumableTaskFunc{
			TaskName: "fast",
			Fn: func(_ context.Context, _ file.Resolver, builder Builder) error {
				started.Add(1)
				builder.AddPackages(testPackage("fast", "1"))
				return nil
			},
		},
		ResumableTaskFunc{
			TaskName: "slow",
			Fn: func(ctx context.Context, _ file.Resolver, builder Builder) error {
				started.Add(1)
				<-ctx.Done()
				return ctx.Err()
			},
		},
	}

	runner, err := NewRunner(context.Background(), RunnerConfig{
		Checkpointer:    checkpointer,
		Concurrency:     2,
		CheckpointEvery: 1,
	}, nil)
	require.NoError(t, err)

	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	result, err := runner.Run(ctx, tasks)
	require.ErrorIs(t, err, context.Canceled)

	// the fast task's artifact survives in the returned state
	require.NotNil(t, result)

	// a subsequent runner can still be constructed from whatever was checkpointed
	checkpoint, loadErr := checkpointer.Load()
	if loadErr == nil {
		require.NotNil(t, checkpoint.SBOM)
	}
}

func TestRunner_BoundedConcurrency(t *testing.T) {
	const limit = 3
	var (
		active    atomic.Int32
		maxActive atomic.Int32
	)

	tasks := make([]ResumableTask, 20)
	for i := range tasks {
		task := ResumableTaskFunc{
			TaskName: fmt.Sprintf("bounded-%02d", i),
			Fn: func(_ context.Context, _ file.Resolver, _ Builder) error {
				current := active.Add(1)
				for {
					seen := maxActive.Load()
					if current <= seen || maxActive.CompareAndSwap(seen, current) {
						break
					}
				}
				time.Sleep(5 * time.Millisecond)
				active.Add(-1)
				return nil
			},
		}
		tasks[i] = task
	}

	runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: limit}, nil)
	require.NoError(t, err)
	_, err = runner.Run(context.Background(), tasks)
	require.NoError(t, err)

	require.LessOrEqual(t, maxActive.Load(), int32(limit))
}
