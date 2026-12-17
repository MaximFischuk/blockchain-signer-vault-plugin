package securemem

import (
	"os"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSecureMem_DarwinCoreDumpPolicy(t *testing.T) {
	if runInSubprocess(t) {
		return
	}
	var limit unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
		t.Fatal(err)
	}
	if limit.Max > 0 {
		limit.Cur = min(limit.Max, uint64(os.Getpagesize()))
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &limit); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Log("core dumps were already disabled by the parent process")
	}

	buf, err := LockMemory(32)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := Destroy(buf); err != nil {
			t.Errorf("Destroy failed: %v", err)
		}
	})
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &limit); err != nil {
		t.Fatal(err)
	}
	if limit.Cur != 0 || limit.Max != 0 {
		t.Fatalf("RLIMIT_CORE = %+v; want both limits zero", limit)
	}
}
