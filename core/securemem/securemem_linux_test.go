package securemem

import (
	"bytes"
	"log/slog"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestSecureMem_LinuxCoreDumpAdviceFailure(t *testing.T) {
	if runInSubprocess(t) {
		return
	}
	buf, err := unix.Mmap(-1, 0, os.Getpagesize(), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_PRIVATE|unix.MAP_ANONYMOUS)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := unix.Munmap(buf); err != nil {
			t.Errorf("Munmap failed: %v", err)
		}
	})

	var log bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, nil)))
	// An unaligned address makes madvise fail without depending on kernel age.
	if err := excludeFromCoreDump(buf[1:]); err != nil {
		t.Fatalf("Linux core-dump advice must remain best-effort: %v", err)
	}
	if !strings.Contains(log.String(), "level=WARN") ||
		!strings.Contains(log.String(), "failed to exclude memory from core dumps") {
		t.Fatalf("expected warning for failed core-dump advice, got %q", log.String())
	}
}
