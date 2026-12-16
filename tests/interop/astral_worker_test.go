package interop

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"

	"ioa.rocks/fabric/astral"
	"ioa.rocks/fabric/astral/daemon"
)

const workerQueue = "subject:jobs"

func (lab *astralLab) grant(t *testing.T, verbs string) (string, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "worker.key")
	id := native(t, true, "circle", "grant", "new", "--state", lab.root, "--passphrase-file", lab.pass,
		"--gate", lab.addr, "--res", workerQueue, "--verbs", verbs, "--out", path)
	return path, strings.Fields(id)[0]
}

func (lab *astralLab) workerStatus(t *testing.T, peer string, active bool) {
	t.Helper()
	until := time.Now().Add(5 * time.Second)
	for {
		var st struct {
			Members  []struct{ Peer string }
			Grantees []string
		}
		must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root)), &st))
		for _, m := range st.Members {
			if m.Peer == peer {
				t.Fatal("worker became a member")
			}
		}
		if slices.Contains(st.Grantees, peer) == active {
			return
		}
		if time.Now().After(until) {
			t.Fatalf("grantee %s active=%t, status %+v", peer, active, st)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestAstralGoWorker(t *testing.T) {
	lab := startAstralLab(t)
	op := lab.operator
	must(t, op.Declare(workerQueue, "shared", nil))
	must(t, op.Declare("subject:other", "shared", nil))
	key, grant := lab.grant(t, "claim")
	signer, err := astral.LoadKeyFile(key)
	must(t, err)
	dial := func(s *astral.Signer) *daemon.Worker {
		t.Helper()
		w, err := daemon.DialGate(t.Context(), s)
		must(t, err)
		t.Cleanup(func() { w.Close() })
		return w
	}
	// A copy of the public proof alone must never keep a connection.
	forged := *signer
	_, forged.Priv, err = ed25519.GenerateKey(rand.Reader)
	must(t, err)
	impostor := dial(&forged)
	if _, err := impostor.Claim(t.Context(), workerQueue, "runner", time.Minute, 1); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatal("wrong signature", err)
	}
	lab.workerStatus(t, impostor.ID().String(), false)

	id, err := op.AppendRequest(workerQueue, astral.Event{Kind: "request", Content: "first"})
	must(t, err)
	w := dial(signer)
	first := time.Now()
	woke, err := w.Wait(t.Context(), workerQueue, time.Second)
	must(t, err)
	if woke != "mail" {
		t.Fatal(woke)
	}
	lab.workerStatus(t, w.ID().String(), true)
	// A fresh transport cannot borrow w's proof even with the correct key.
	onlyKey := *signer
	onlyKey.Chain = nil
	if _, err := dial(&onlyKey).Claim(t.Context(), workerQueue, "runner", time.Minute, 1); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatal("reused another transport's proof", err)
	}
	// Go omits the chain after the first call.
	if _, err := w.Claim(t.Context(), "subject:other", "runner", time.Minute, 1); err == nil {
		t.Fatal("claimed outside scope")
	}
	if _, err := w.Append(t.Context(), workerQueue, astral.Event{Kind: "job"}); err == nil {
		t.Fatal("published with claim grant")
	}
	claims, err := w.Claim(t.Context(), workerQueue, "runner", time.Minute, 1)
	must(t, err)
	if len(claims) != 1 || !claims[0].Awaited || claims[0].Event.ID != id {
		t.Fatal(claims)
	}
	// A new transport using the same key can finish the original lease.
	other := dial(signer)
	delivered, err := other.Complete(t.Context(), workerQueue, id, astral.Event{Kind: "result", Content: "done"})
	must(t, err)
	if !delivered {
		t.Fatal("reply not delivered")
	}
	got, err := op.Outcome(workerQueue, id, 1)
	must(t, err)
	if got == nil || got.Signer != signer.Key || got.Content != "done" {
		t.Fatal(got)
	}
	must(t, astral.VerifyReply(astral.Ref{Circle: signer.Circle, Name: workerQueue}, *got))
	// Exercise a second signed request past the 30-second handshake grace.
	time.Sleep(time.Until(first.Add(32 * time.Second)))
	must(t, w.Heartbeat(t.Context(), "jobs", 5*time.Second))
	native(t, true, "circle", "grant", "revoke", "--state", lab.root, "--passphrase-file", lab.pass, grant)
	lab.workerStatus(t, w.ID().String(), false)
	lab.workerStatus(t, other.ID().String(), false)
	if _, err := w.Claim(t.Context(), workerQueue, "runner", time.Minute, 1); err == nil {
		t.Fatal("cached grant survived revocation")
	}
	if _, err := dial(signer).Claim(t.Context(), workerQueue, "runner", time.Minute, 1); err == nil {
		t.Fatal("new connection accepted revoked key")
	}
}

// Each invocation starts an ephemeral transport and signs with the same
// grant. In particular wait then claim share one connection and proof.
func TestAstralRustWorker(t *testing.T) {
	for _, host := range []string{"rust", "rust-quic", "go"} {
		t.Run(host, func(t *testing.T) {
			listen := loopback
			if host == "rust-quic" {
				listen = "/ip4/127.0.0.1/udp/0/quic-v1"
			}
			lab := startAstralLabOn(t, listen)
			op := lab.operator
			key, _ := lab.grant(t, "claim,publish")
			args := []string{"astral", "worker", "--key", key}
			if host == "go" {
				var addr string
				op, addr = lab.startGoJournal(t, lab.join(t, "gate"), true)
				args = append(args, "--gate", "broken", "--gate", addr)
			}
			invoke := func(ok bool, cmd ...string) string {
				t.Helper()
				return native(t, ok, append(args, cmd...)...)
			}
			must(t, op.Declare(workerQueue, "shared", nil))
			id, err := op.AppendRequest(workerQueue, astral.Event{Kind: "request", Content: "work"})
			must(t, err)
			var claims []astral.Claimed
			must(t, json.Unmarshal([]byte(invoke(true, "claim", workerQueue, "--wait-s", "2")), &claims))
			if len(claims) != 1 || !claims[0].Awaited || claims[0].Event.ID != id {
				t.Fatal(claims)
			}
			nativeInput(t, true, "done\n\n", append(args, "complete", workerQueue, id, "-")...)
			reply, err := op.Outcome(workerQueue, id, 1)
			must(t, err)
			signer, err := astral.LoadKeyFile(key)
			must(t, err)
			if reply == nil || reply.Content != "done" || reply.Signer != signer.Key {
				t.Fatal(reply)
			}
			must(t, astral.VerifyReply(astral.Ref{Circle: signer.Circle, Name: workerQueue}, *reply))
			nativeInput(t, true, "two\nlines\n", append(args, "append", workerQueue, "-", "--id", "cast")...)
			if !strings.Contains(invoke(true, "wait", workerQueue, "--timeout-s", "1"), "mail") {
				t.Fatal("did not wake")
			}
			must(t, json.Unmarshal([]byte(invoke(true, "claim", workerQueue)), &claims))
			if len(claims) != 1 || claims[0].Event.Content != "two\nlines" {
				t.Fatal(claims)
			}
			invoke(true, "ack", workerQueue, "cast")
			invoke(true, "heartbeat", "jobs", "--ttl-s", "5")
			invoke(false, "append", "subject:other", "outside")
			st, err := op.Status()
			must(t, err)
			if len(st.Hosted) != 1 || st.Hosted[0].Pending != 0 {
				t.Fatal(st.Hosted)
			}
		})
	}
}

func TestAstralRustWorkerDark(t *testing.T) {
	lab := startAstralLab(t)
	key, _ := lab.grant(t, "claim")
	root := lab.join(t, "dark")
	wait, _ := nativeNode(t, root)
	addr := wait("Listening ")
	must(t, daemon.NewClient(filepath.Join(root, "store", "astral")).Declare(workerQueue, "shared", nil))
	native(t, false, "astral", "worker", "claim", workerQueue, "--key", key, "--gate", addr)
}

// Exercise a separate presentation, then deliberately reuse the same
// libp2p identity on a new connection. A peer ID alone cannot recover a
// proof. The worker must present it again.
func TestAstralVisitor(t *testing.T) {
	lab := startAstralLab(t)
	must(t, lab.operator.Declare(workerQueue, "shared", nil))
	key, _ := lab.grant(t, "claim")
	signer, err := astral.LoadKeyFile(key)
	must(t, err)
	gate, err := peer.AddrInfoFromString(lab.addr)
	must(t, err)
	h := node(t)
	connect := func() { must(t, h.Connect(t.Context(), *gate)) }
	connect()
	type response struct {
		Error string       `cbor:"err"`
		Refs  []astral.Ref `cbor:"refs"`
	}
	send := func(op string, includeProof bool, changeConsumer bool) response {
		t.Helper()
		ref := astral.Ref{Circle: signer.Circle, Name: workerQueue}
		consumer := ""
		if op == "claim" {
			consumer = "runner"
		}
		pr := signer.Sign(op, ref, "", consumer, "", time.Now())
		if !includeProof {
			pr.Chain = nil
		}
		if changeConsumer {
			consumer = "other"
		}
		req := map[string]any{"op": op, "name": ref.Name, "circle": ref.Circle, "consumer": consumer, "principal": pr}
		data, err := cbor.Marshal(req)
		must(t, err)
		stream, err := h.NewStream(t.Context(), gate.ID, "/astral/subject/2")
		must(t, err)
		defer stream.Close()
		must(t, stream.SetDeadline(time.Now().Add(5*time.Second)))
		_, err = stream.Write(append(binary.AppendUvarint(nil, uint64(len(data))), data...))
		must(t, err)
		reader := bufio.NewReader(stream)
		length, err := binary.ReadUvarint(reader)
		must(t, err)
		if length > 256*1024 {
			t.Fatal("oversized frame")
		}
		data = make([]byte, length)
		_, err = io.ReadFull(reader, data)
		must(t, err)
		var reply response
		must(t, cbor.Unmarshal(data, &reply))
		return reply
	}
	if reply := send("present", true, false); reply.Error != "" {
		t.Fatal(reply)
	}
	lab.workerStatus(t, h.ID().String(), true)
	if reply := send("registry", false, false); reply.Error == "" || len(reply.Refs) != 0 {
		t.Fatal("disclosed registry", reply)
	}
	if reply := send("claim", false, false); reply.Error != "" {
		t.Fatal(reply)
	}
	must(t, h.Network().ClosePeer(gate.ID))
	lab.workerStatus(t, h.ID().String(), false)
	connect()
	if reply := send("claim", false, false); !strings.Contains(reply.Error, "denied") {
		t.Fatal("proof survived disconnect", reply)
	}
	eventually(t, func() bool { return h.Network().Connectedness(gate.ID) == network.NotConnected })
	connect()
	if reply := send("present", true, false); reply.Error != "" {
		t.Fatal(reply)
	}
	if reply := send("claim", false, true); !strings.Contains(reply.Error, "denied") {
		t.Fatal("accepted changed consumer", reply)
	}
	eventually(t, func() bool { return h.Network().Connectedness(gate.ID) == network.NotConnected })
}

func TestAstralWorkerRotation(t *testing.T) {
	lab := startAstralLab(t)
	must(t, lab.operator.Declare(workerQueue, "shared", nil))
	_, err := lab.operator.AppendRequest(workerQueue, astral.Event{Kind: "request", Content: "job"})
	must(t, err)
	dial := func(file string) *daemon.Worker {
		signer, err := astral.LoadKeyFile(file)
		must(t, err)
		w, err := daemon.DialGate(t.Context(), signer)
		must(t, err)
		t.Cleanup(func() { w.Close() })
		return w
	}
	rotate := func(epoch int, flags ...string) {
		native(t, true, append([]string{"circle", "rotate", "--state", lab.root, "--passphrase-file", lab.pass}, flags...)...)
		eventually(t, func() bool {
			var status struct{ Handovers int }
			must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root)), &status))
			return status.Handovers == epoch
		})
	}
	check := func(w *daemon.Worker) {
		t.Helper()
		woke, err := w.Wait(t.Context(), workerQueue, time.Second)
		must(t, err)
		if woke != "mail" {
			t.Fatal(woke)
		}
		lab.workerStatus(t, w.ID().String(), true)
	}
	original, _ := lab.grant(t, "claim")
	first := dial(original)
	check(first)
	rotate(1)
	check(first)
	key, _ := lab.grant(t, "claim")
	second := dial(key)
	check(second)
	rotate(2, "--compromised")
	lab.workerStatus(t, second.ID().String(), false)
	check(first)
	if _, err := dial(key).Wait(t.Context(), workerQueue, time.Second); err == nil {
		t.Fatal("fresh connection accepted compromised proof")
	}
	latest, _ := lab.grant(t, "claim")
	check(dial(latest))
}
