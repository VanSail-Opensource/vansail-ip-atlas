package pipeline

import (
	"context"
	"errors"
	"testing"

	"vansail-ip-atlas/internal/via3"
)

func TestSpatialRowBatchesPreserveOrderAndJoinOnFailure(t *testing.T) {
	policyError := errors.New("producer error")
	sinkError := errors.New("consumer error")
	for _, stop := range []error{nil, policyError, sinkError} {
		t.Run(map[error]string{nil: "complete", policyError: "producer", sinkError: "consumer"}[stop], func(t *testing.T) {
			closed := make(chan struct{})
			producer := func(_ context.Context, emit func(via3.PublicRecord) error) error {
				defer close(closed)
				for i := range 530 {
					if err := emit(via3.PublicRecord{ASN: uint32(i + 1)}); err != nil {
						return err
					}
				}
				if stop == policyError {
					return stop
				}
				return nil
			}
			count := 0
			err := emitSpatialRows(context.Background(), producer, func(row via3.PublicRecord) error {
				count++
				if row.ASN != uint32(count) {
					return errors.New("out of order")
				}
				if stop == sinkError && count == 70 {
					return stop
				}
				return nil
			})
			want := 530
			if stop == sinkError {
				want = 70
			}
			if err != stop || count != want {
				t.Fatalf("count=%d want=%d error=%v want=%v", count, want, err, stop)
			}
			select {
			case <-closed:
			default:
				t.Fatal("producer not joined")
			}
		})
	}
}
