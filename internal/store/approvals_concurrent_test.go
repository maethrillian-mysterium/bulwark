package store

import (
	"fmt"
	"sync"
	"testing"
)

func TestRecordDecision_ConcurrentWritersKeepRejection(t *testing.T) {
	lost := 0
	for round := 0; round < 50; round++ {
		s, err := Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		d := "sha256:" + fmt.Sprintf("%064d", 1)
		if err := s.RecordDecision(ApprovalRecord{ApprovalKey: ApprovalKey{ContainerID: "web", RegistryDigest: d}, ContainerName: "web", Decision: DecisionApproved}); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = s.RecordDecision(ApprovalRecord{ApprovalKey: ApprovalKey{ContainerID: "web", RegistryDigest: d}, ContainerName: "web", Decision: DecisionRejected})
		}()
		go func() {
			defer wg.Done()
			_ = s.RecordDecision(ApprovalRecord{ApprovalKey: ApprovalKey{ContainerID: "db", RegistryDigest: d}, ContainerName: "db", Decision: DecisionApproved})
		}()
		wg.Wait()
		rec, _ := s.LookupDecision(ApprovalKey{ContainerID: "web", RegistryDigest: d})
		if rec != nil && rec.Decision == DecisionApproved {
			lost++
		}
	}
	t.Logf("veto lost in %d/50 rounds", lost)
	if lost > 0 {
		t.Errorf("rejection lost to a concurrent unrelated decision: web stays APPROVED")
	}
}
