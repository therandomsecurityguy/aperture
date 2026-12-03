package state

import (
	"testing"
)

func TestCursorAdvanceOnlyForward(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	ms, _ := st.Cursor("opencode")
	if ms != 0 {
		t.Fatal("new source must start at 0")
	}
	if err := st.AdvanceCursor("opencode", 1000); err != nil {
		t.Fatal(err)
	}
	if err := st.AdvanceCursor("opencode", 500); err != nil {
		t.Fatal(err)
	}
	ms, _ = st.Cursor("opencode")
	if ms != 1000 {
		t.Fatalf("cursor must never move backward: %d", ms)
	}
}

func TestOutboxAckLifecycle(t *testing.T) {
	st, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	if err := st.Enqueue("b1", []byte("sealed-1"), 100); err != nil {
		t.Fatal(err)
	}
	if err := st.Enqueue("b2", []byte("sealed-2"), 200); err != nil {
		t.Fatal(err)
	}
	// Idempotent enqueue (replay must not duplicate).
	if err := st.Enqueue("b1", []byte("sealed-1"), 100); err != nil {
		t.Fatal(err)
	}
	pending, err := st.Pending(10)
	if err != nil || len(pending) != 2 {
		t.Fatalf("expected 2 pending, got %d (%v)", len(pending), err)
	}
	if pending[0].BatchID != "b1" {
		t.Fatal("oldest-first ordering")
	}
	if err := st.MarkAttempt("b1"); err != nil {
		t.Fatal(err)
	}
	if err := st.Ack("b1"); err != nil {
		t.Fatal(err)
	}
	pending, _ = st.Pending(10)
	if len(pending) != 1 || pending[0].BatchID != "b2" {
		t.Fatal("ack must remove exactly the acked batch")
	}
}
