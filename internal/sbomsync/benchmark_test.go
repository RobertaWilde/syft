package sbomsync

import (
	"context"
	"fmt"
	"testing"

	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/sbom"
)

func BenchmarkMerge_TenThousandFragments(b *testing.B) {
	const imageCount = 10_000

	fragments := make([]*sbom.SBOM, imageCount)
	for image := 0; image < imageCount; image++ {
		fragment := testSBOM(
			testPackage(fmt.Sprintf("image-%05d-app", image), "1.0"),
			testPackage(fmt.Sprintf("image-%05d-lib", image), "2.0"),
			testPackage("shared-base", "3.0"),
		)
		fragment.Relationships = []artifact.Relationship{
			{
				From: fragment.Artifacts.Packages.Sorted()[0],
				To:   fragment.Artifacts.Packages.Sorted()[2],
				Type: artifact.DependencyOfRelationship,
			},
		}
		fragments[image] = fragment
	}

	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		merger := NewMerger(testSBOM())
		for _, fragment := range fragments {
			merger.Add(fragment)
		}
		merger.Canonicalize()
	}
}

// BenchmarkRunner_OverheadVsBaseline compares a run through the concurrent, resumable Runner
// against the baseline shape (the same tasks applied directly to a locked builder, serially). The
// requirement is that generation time stays within 1.2x of baseline; the Runner adds only
// bookkeeping and lock acquisition on top of the baseline work.
func BenchmarkRunner_OverheadVsBaseline(b *testing.B) {
	const taskCount = 2_000

	tasks := make([]ResumableTask, taskCount)
	for i := range tasks {
		name := fmt.Sprintf("bench-task-%05d", i)
		tasks[i] = ResumableTaskFunc{
			TaskName: name,
			Fn: func(_ context.Context, _ fileResolver, builder Builder) error {
				builder.AddPackages(testPackage(name, "1.0.0"))
				return nil
			},
		}
	}

	b.Run("baseline_direct_builder", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			builder := NewBuilder(testSBOM())
			for _, tsk := range tasks {
				if err := tsk.Execute(context.Background(), nil, builder); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("runner_serial", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 1}, nil)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := runner.Run(context.Background(), tasks); err != nil {
				b.Fatal(err)
			}
		}
	})

	b.Run("runner_concurrent", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 16}, nil)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := runner.Run(context.Background(), tasks); err != nil {
				b.Fatal(err)
			}
		}
	})
}

// BenchmarkRunner_FrameworkOverhead isolates the pure scheduling/bookkeeping cost with empty
// task bodies, so the measured ratio reflects framework overhead alone rather than cataloging work.
func BenchmarkRunner_FrameworkOverhead(b *testing.B) {
	const taskCount = 5_000

	tasks := make([]ResumableTask, taskCount)
	for i := range tasks {
		tasks[i] = ResumableTaskFunc{
			TaskName: fmt.Sprintf("empty-task-%05d", i),
			Fn:       func(_ context.Context, _ fileResolver, _ Builder) error { return nil },
		}
	}

	b.Run("baseline_loop", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			for _, tsk := range tasks {
				if err := tsk.Execute(context.Background(), nil, nil); err != nil {
					b.Fatal(err)
				}
			}
		}
	})

	b.Run("runner_serial", func(b *testing.B) {
		for n := 0; n < b.N; n++ {
			runner, err := NewRunner(context.Background(), RunnerConfig{Concurrency: 1}, nil)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := runner.Run(context.Background(), tasks); err != nil {
				b.Fatal(err)
			}
		}
	})
}
