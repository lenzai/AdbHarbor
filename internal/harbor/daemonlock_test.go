package harbor

import (
	"os"
	"runtime"
	"syscall"
	"testing"
	"time"
)

// The lock that allows one daemon must outlast a garbage collection: the *os.File
// behind it is closed, and the lock let go, once nothing refers to it any more.
func TestDaemonKeepsItsLock(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "harbor") // short: a socket path has a limit
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	t.Setenv("ADB_HARBOR_DIR", dir)
	if err := os.WriteFile(ConfigPath(), []byte(`{"proxy_enabled": false, "mcp_port": 0, "real_adb": "/usr/bin/true"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	go RunDaemon()
	for i := 0; Ping() != nil; i++ {
		if i == 100 {
			t.Fatal("the daemon did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	for i := 0; i < 5; i++ {
		runtime.GC()
		time.Sleep(20 * time.Millisecond)
	}
	f, err := os.OpenFile(LockPath(), os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil {
		t.Fatal("a second daemon could take the lock while the first runs")
	}
}
