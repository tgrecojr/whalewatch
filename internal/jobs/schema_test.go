package jobs_test

import (
	"context"
	"sync"
	"testing"

	"github.com/tgrecojr/whalewatch/internal/jobs"
)

// Replicas start together on an empty database, and again on a current one.
//
// @spec JOB-STORE-008
func TestSchemaIsAppliedOnce(t *testing.T) {
	url := newDatabase(t)
	for _, when := range []string{"an empty database", "a current one"} {
		var wait sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			wait.Go(func() {
				var store *jobs.Store
				if store, errs[i] = jobs.Open(context.Background(), url, jobs.DefaultSettings()); errs[i] == nil {
					store.Close()
				}
			})
		}
		wait.Wait()
		for _, err := range errs {
			if err != nil {
				t.Fatalf("opening %s: %v", when, err)
			}
		}
	}
}
