package pipeline

import (
	"context"

	"vansail-ip-atlas/internal/via3"
)

// Produce quality and /24 profile rows while the compiler consumes the prior
// batch. The consumer alone invokes the sorter and cache taps in the original
// order. Two reusable 64-row batches bound retained output, including dense
// profiles, and there is at most one worker per spatial leaf.
func emitSpatialRows(ctx context.Context, produce Producer, emit func(via3.PublicRecord) error) (returnErr error) {
	const rowsPerBatch = 64
	ctx, cancel := context.WithCancel(ctx)
	available := make(chan []via3.PublicRecord, 2)
	available <- make([]via3.PublicRecord, 0, rowsPerBatch)
	available <- make([]via3.PublicRecord, 0, rowsPerBatch)
	ready := make(chan []via3.PublicRecord, 1)
	done := make(chan error, 1)
	go func() {
		defer close(ready)
		batch := <-available
		send := func() error {
			select {
			case ready <- batch:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		err := produce(ctx, func(row via3.PublicRecord) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			batch = append(batch, row)
			if len(batch) == rowsPerBatch {
				if err := send(); err != nil {
					batch = nil
					return err
				}
				batch = nil // The consumer now owns the sent backing array.
				select {
				case batch = <-available:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		})
		// Deliver preceding rows before any producer error, just as in the
		// synchronous path. Only a canceled consumer discards pending rows.
		if len(batch) != 0 {
			if sendErr := send(); err == nil {
				err = sendErr
			}
		}
		done <- err
	}()
	defer func() {
		cancel()
		if err := <-done; returnErr == nil {
			returnErr = err
		}
	}()
	for batch := range ready {
		for _, row := range batch {
			if err := ctx.Err(); err != nil {
				return err
			}
			if err := emit(row); err != nil {
				return err
			}
		}
		clear(batch)
		available <- batch[:0]
	}
	return ctx.Err()
}
