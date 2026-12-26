package harbor

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testBroker(t *testing.T) (*Broker, *httptest.Server) {
	t.Helper()
	t.Setenv("ADB_HARBOR_DIR", t.TempDir())
	b := &Broker{
		leases:   map[string]*Lease{},
		queues:   map[string][]*Waiter{},
		waiters:  map[string]*Waiter{},
		cleaning: map[string]bool{},
	}
	b.cfg.Store(DefaultConfig())
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/wait", b.handleWait)
	mux.HandleFunc("/v1/cancel", b.handleCancel)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return b, srv
}

func ask(b *Broker, session string) (*Lease, *Waiter) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.acquireLocked(AcquireReq{
		Serial: "DEV1", Session: session, Holder: session, Command: true,
	}, time.Now(), time.Minute)
}

func queued(b *Broker) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.queues["DEV1"]) + len(b.waiters)
}

func TestWaiterDroppedWhenItsRequestIsCut(t *testing.T) {
	b, srv := testBroker(t)
	ask(b, "holder")
	_, wt := ask(b, "waiter")

	ctx, cancel := context.WithCancel(context.Background())
	body, _ := json.Marshal(WaitReq{WaiterID: wt.ID, WaitMS: 20000})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/v1/wait", strings.NewReader(string(body)))
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			resp.Body.Close()
		}
	}()
	time.Sleep(100 * time.Millisecond)
	cancel()
	<-done
	for end := time.Now().Add(2 * time.Second); queued(b) > 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waiter still queued after its client went away")
		}
	}
}

func TestCancelLeavesTheQueue(t *testing.T) {
	b, srv := testBroker(t)
	holder, _ := ask(b, "holder")
	_, gone := ask(b, "gone")
	_, next := ask(b, "next")

	resp, err := http.Post(srv.URL+"/v1/cancel", "application/json", strings.NewReader(`{"waiter_id":"`+gone.ID+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked(holder, "released")
	if l := b.leases["DEV1"]; l == nil || l.Session != "next" || next.lease != l {
		t.Fatalf("device went to %+v, want session next", l)
	}
}

func TestDroppedWaiterKeepsLeaseSharedWithItsSession(t *testing.T) {
	b, _ := testBroker(t)
	holder, _ := ask(b, "holder")
	_, w1 := ask(b, "same")
	_, w2 := ask(b, "same")
	b.mu.Lock()
	b.expireLocked(holder, "released")
	l := b.leases["DEV1"]
	b.mu.Unlock()

	b.dropWaiter(w1)
	b.dropWaiter(w1) // a second cancel changes nothing
	if b.leases["DEV1"] != l || l.Running != 1 {
		t.Fatalf("lease lost or miscounted: running=%d", l.Running)
	}
	b.dropWaiter(w2)
	if b.leases["DEV1"] != nil {
		t.Fatal("lease kept although nobody is left to use it")
	}
}
