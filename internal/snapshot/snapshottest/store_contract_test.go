package snapshottest_test

import (
	"testing"

	"github.com/tgrecojr/whalewatch/internal/s3store/storetest"
	"github.com/tgrecojr/whalewatch/internal/snapshot/snapshottest"
	"github.com/tgrecojr/whalewatch/internal/snapshot/updater"
)

// The store the other components' tests use is held to the contract of S3.
// @spec STORE-TEST-003
func TestMemStoreKeepsTheStoreContract(t *testing.T) {
	storetest.Run(t, func(*testing.T) updater.Store { return snapshottest.NewMemStore() })
}
