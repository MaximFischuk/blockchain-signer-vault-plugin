package securemem

import (
	"fmt"

	"golang.org/x/sys/unix"
)

func excludeFromCoreDump(_ []byte) error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("failed to disable process core dumps: %w", err)
	}
	return nil
}
