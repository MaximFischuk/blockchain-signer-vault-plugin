package securemem

import (
	"log/slog"

	"golang.org/x/sys/unix"
)

func excludeFromCoreDump(b []byte) error {
	if err := unix.Madvise(b, unix.MADV_DONTDUMP); err != nil {
		slog.Warn("securemem: failed to exclude memory from core dumps", "err", err)
	}
	return nil
}
