package interop

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/protocol"
	"ioa.rocks/fabric/astral"
	"ioa.rocks/fabric/astral/daemon"
)

// Deliver the request to the real Go handler, then lose the first response
// after the Go journal has handled the operation.
type interruptHost struct {
	host.Host
	attempts  atomic.Int32
	operation string
}

type interruptStream struct {
	network.Stream
	input io.Reader
	drop  bool
}

func (s *interruptStream) Read(b []byte) (int, error) { return s.input.Read(b) }
func (s *interruptStream) Write(b []byte) (int, error) {
	if s.drop {
		s.Reset()
		return 0, io.ErrClosedPipe
	}
	return s.Stream.Write(b)
}

func (h *interruptHost) SetStreamHandler(id protocol.ID, handle network.StreamHandler) {
	if id != daemon.Protocol {
		h.Host.SetStreamHandler(id, handle)
		return
	}
	h.Host.SetStreamHandler(id, func(s network.Stream) {
		s.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := bufio.NewReader(s)
		length, err := binary.ReadUvarint(r)
		if err != nil || length > 1<<20 {
			s.Reset()
			return
		}
		body := make([]byte, length)
		if _, err := io.ReadFull(r, body); err != nil {
			s.Reset()
			return
		}
		var req struct {
			Op string `cbor:"op"`
		}
		if cbor.Unmarshal(body, &req) != nil {
			s.Reset()
			return
		}
		frame := append(binary.AppendUvarint(nil, length), body...)
		handle(&interruptStream{Stream: s, input: io.MultiReader(bytes.NewReader(frame), r),
			drop: req.Op == h.operation && h.attempts.Add(1) == 1})
	})
}

func TestAstralClaimReset(t *testing.T) {
	lab := startAstralLab(t)
	leaf := lab.join(t, "holder")
	fd := newGoMember(t, lab.root, leaf, false)
	host := &interruptHost{Host: fd.Host, operation: "claim"}
	fd.Host = host
	remote, _ := runGoJournal(t, leaf, fd)
	const name = "subject:queues/claim-reset"
	must(t, remote.DeclareSpread(name, nil))
	awaitPlacement(t, lab.operator, name, 1)
	_, _, err := lab.operator.Append(name, astral.Event{Kind: "work", ID: "job"})
	must(t, err)
	jobs, err := lab.operator.Claim(name, "runner", 30, 1)
	must(t, err)
	if len(jobs) != 1 || jobs[0].Event.ID != "job" || host.attempts.Load() != 2 {
		t.Fatalf("after reset: %v (%d attempts)", jobs, host.attempts.Load())
	}
	must(t, lab.operator.Ack(name, "runner", "job"))
	status, err := remote.Status()
	must(t, err)
	if status.Hosted[0].Pending != 0 {
		t.Fatal("lease not acknowledged")
	}
}

func TestAstralOutcomeReset(t *testing.T) {
	lab := startAstralLab(t)
	leaf := lab.join(t, "holder")
	fd := newGoMember(t, lab.root, leaf, false)
	host := &interruptHost{Host: fd.Host, operation: "outcome"}
	fd.Host = host
	remote, _ := runGoJournal(t, leaf, fd)
	const name = "subject:queues/outcome-reset"
	must(t, remote.DeclareSpread(name, nil))
	awaitPlacement(t, lab.operator, name, 1)
	id, err := lab.operator.AppendRequest(name, astral.Event{Kind: "job", ID: "work"})
	must(t, err)
	jobs, err := remote.Claim(name, "runner", 30, 1)
	must(t, err)
	if len(jobs) != 1 || jobs[0].Event.ID != id {
		t.Fatal(jobs)
	}
	ok, err := remote.Complete(name, id, astral.Event{Kind: "result", Content: "done"})
	must(t, err)
	if !ok {
		t.Fatal("reply was not stored")
	}
	reply, err := lab.operator.Outcome(name, id, 1)
	must(t, err)
	if reply == nil || reply.Content != "done" || reply.CorrelationID != id || host.attempts.Load() != 2 {
		t.Fatalf("after reset: %v (%d attempts)", reply, host.attempts.Load())
	}
	must(t, lab.operator.Release(name, id))
}
