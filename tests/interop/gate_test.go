package interop

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
	"ioa.rocks/fabric/admission"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/fabricnet"
	"ioa.rocks/fabric/statement"
)

type gateLab struct {
	root, owner, pass, addr string
	key                     ed25519.PrivateKey
	did                     string
}

func newGateLab(t *testing.T) gateLab {
	t.Helper()
	dir := t.TempDir()
	lab := gateLab{root: filepath.Join(dir, "gate"), owner: filepath.Join(dir, "owner"), pass: filepath.Join(dir, "pass")}
	must(t, os.WriteFile(lab.pass, []byte("test only"), 0600))
	native(t, true, "circle", "init", "--state", lab.owner, "--passphrase-file", lab.pass, "--name", "lab", "--device", "desk", "--listen", loopback)
	held, err := circle.Open(filepath.Join(lab.owner, "node", "circles", "lab"))
	must(t, err)
	lab.key, err = held.Unlock("test only")
	must(t, err)
	lab.did = held.Config.DID
	gate := native(t, true, "device", "--state", lab.root)
	bundle := filepath.Join(dir, "bundle")
	native(t, true, "circle", "admit", "--state", lab.owner, "--passphrase-file", lab.pass, "--name", "gate", "--role", "gate", "--out", bundle, gate)
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	lab.addr = fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", socket.Addr().(*net.TCPAddr).Port)
	must(t, socket.Close())
	native(t, true, "join", "--state", lab.root, "--listen", lab.addr, bundle)
	if strings.Contains(native(t, true, "circle", "list", "--state", lab.root), "owner=true") {
		t.Fatal("gate has owner key")
	}
	return lab
}

func (lab gateLab) connect(t *testing.T, ctx context.Context, gate peer.AddrInfo, device host.Host, name, role string) {
	t.Helper()
	public, err := device.ID().ExtractPublicKey()
	must(t, err)
	raw, err := public.Raw()
	must(t, err)
	own, err := cert.Issue(lab.key, ed25519.PublicKey(raw), role, cert.Meta{Name: name}, time.Now().Add(-time.Minute), time.Hour)
	must(t, err)
	table := fabricnet.NewMemberStore(statement.NewDIDRoot(lab.did))
	t.Cleanup(table.Close)
	auth := fabricnet.NewAuthService(device, table, own, 30*time.Second, nil)
	t.Cleanup(auth.Close)
	must(t, device.Connect(ctx, gate))
	must(t, auth.Authenticate(ctx, gate.ID))
}

func TestNativeGate(t *testing.T) {
	lab := newGateLab(t)
	wait, stop := nativeNode(t, lab.root, "--relay", "--listed", "--announce", lab.addr)
	pin := wait("Listening ")
	gate, err := peer.AddrInfoFromString(pin)
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	caller, callee, stranger := node(t), node(t), node(t)
	must(t, stranger.Connect(ctx, *gate))
	if _, err := client.Reserve(ctx, stranger, *gate); err == nil {
		t.Fatal("unauthenticated peer reserved a slot")
	}
	lab.connect(t, ctx, *gate, caller, "caller", cert.CmdMember)
	lab.connect(t, ctx, *gate, callee, "callee", cert.CmdMember)
	_, err = client.Reserve(ctx, callee, *gate)
	must(t, err)
	target := peer.AddrInfo{ID: callee.ID(), Addrs: []ma.Multiaddr{ma.StringCast(pin + "/p2p-circuit")}}
	if err := stranger.Connect(ctx, target); err == nil {
		t.Fatal("stranger opened a circuit")
	}
	checkCircuit(t, ctx, caller, target)
	stop()
	// The learned roster persists into a dark restart.
	restarted, _ := nativeNode(t, lab.root, "--relay", "--announce", lab.addr)
	restarted("Listening ")
	roster := native(t, true, "circle", "list", "--state", lab.root)
	for _, name := range []string{"caller", "callee"} {
		if !strings.Contains(roster, name+" ") {
			t.Fatalf("lost %s after restart", name)
		}
	}
	unknown := node(t)
	if _, err := client.Reserve(ctx, unknown, *gate); err == nil {
		t.Fatal("dark gate allowed a stranger")
	}
}

func TestNativeQueue(t *testing.T) {
	lab := newGateLab(t)
	admin, member, applicant, denied := node(t), node(t), node(t), node(t)
	wait, _ := nativeNode(t, lab.root, "--relay", "--announce", lab.addr, "--queue-admin", admin.ID().String())
	gate, err := peer.AddrInfoFromString(wait("Listening "))
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	lab.connect(t, ctx, *gate, admin, "operator", cert.CmdMember)
	lab.connect(t, ctx, *gate, member, "visitor", cert.CmdMember)
	if _, err = admission.RemoteList(ctx, member, gate.ID); err == nil {
		t.Fatal("non-operator member read pending requests")
	}
	request := func(h host.Host, name string) admission.JoinRequest {
		t.Helper()
		pub, err := h.ID().ExtractPublicKey()
		must(t, err)
		raw, err := pub.Raw()
		must(t, err)
		must(t, h.Connect(ctx, *gate))
		return admission.JoinRequest{DevicePub: raw, Name: name, Circle: lab.did}
	}
	a, b := request(applicant, "leaf"), request(denied, "second")
	if _, err = admission.Request(ctx, denied, gate.ID, a); err == nil {
		t.Fatal("spoofed request accepted")
	}
	poll := func(h host.Host, req admission.JoinRequest, want admission.Status) *admission.JoinResponse {
		t.Helper()
		resp, err := admission.Request(ctx, h, gate.ID, req)
		must(t, err)
		if resp.Status != want || resp.CircleDID != lab.did {
			t.Fatalf("unexpected response: %+v", resp)
		}
		return resp
	}
	poll(applicant, a, admission.StatusPending)
	poll(applicant, a, admission.StatusPending)
	poll(denied, b, admission.StatusPending)
	requests, err := admission.RemoteList(ctx, admin, gate.ID)
	must(t, err)
	fp := admission.Fingerprint(a.DevicePub)
	if len(requests) != 2 || requests[0].Fingerprint != fp || requests[0].Name != "leaf" || string(requests[0].DevicePub) != string(a.DevicePub) || requests[0].ReceivedAt.IsZero() {
		t.Fatalf("bad queue %+v", requests)
	}
	issue := func(req admission.JoinRequest) []byte {
		c, err := cert.Issue(lab.key, ed25519.PublicKey(req.DevicePub), cert.CmdMember, cert.Meta{Name: req.Name}, time.Now().Add(-time.Minute), time.Hour)
		must(t, err)
		raw, err := c.Marshal()
		must(t, err)
		return raw
	}
	if err := admission.RemoteApprove(ctx, admin, gate.ID, fp, issue(b)); err == nil {
		t.Fatal("approval for wrong device accepted")
	}
	poll(applicant, a, admission.StatusPending)
	must(t, admission.RemoteDeny(ctx, admin, gate.ID, admission.Fingerprint(b.DevicePub)))
	poll(denied, b, admission.StatusDenied)
	raw := issue(a)
	// Simulate the grace connection ending while approval is outstanding.
	must(t, applicant.Network().ClosePeer(gate.ID))
	must(t, admission.RemoteApprove(ctx, admin, gate.ID, fp, raw))
	must(t, applicant.Connect(ctx, *gate))
	approved := poll(applicant, a, admission.StatusApproved)
	if string(approved.Cert) != string(raw) {
		t.Fatal("wrong admission delivered")
	}
	if _, err = client.Reserve(ctx, applicant, *gate); err == nil {
		t.Fatal("approval without handshake opened a relay slot")
	}
	own, err := cert.Unmarshal(raw)
	must(t, err)
	table := fabricnet.NewMemberStore(statement.NewDIDRoot(lab.did))
	defer table.Close()
	auth := fabricnet.NewAuthService(applicant, table, own, 30*time.Second, nil)
	defer auth.Close()
	must(t, auth.Authenticate(ctx, gate.ID))
	_, err = client.Reserve(ctx, applicant, *gate)
	must(t, err)
}

func TestNativeQueueCLI(t *testing.T) {
	lab := newGateLab(t)
	list := native(t, true, "circle", "list", "--state", lab.owner)
	operator := ""
	for _, line := range strings.Split(list, "\n") {
		if strings.HasPrefix(line, "desk ") {
			operator = strings.Fields(line)[2]
		}
	}
	if operator == "" {
		t.Fatal(list)
	}
	wait, _ := nativeNode(t, lab.root, "--relay", "--announce", lab.addr, "--queue-admin", operator)
	addr := wait("Listening ")
	gate, err := peer.AddrInfoFromString(addr)
	must(t, err)
	owner, _ := nativeNode(t, lab.owner, "--pin", addr)
	owner("Authenticated gate ")
	owner("Sync ")
	var snapshot struct {
		Local   string
		Members []struct {
			Peer  string
			Links []struct{ Path string }
		}
	}
	must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.owner)), &snapshot))
	found := false
	for _, m := range snapshot.Members {
		if m.Peer == gate.ID.String() && len(m.Links) == 1 && m.Links[0].Path == "direct" {
			found = true
		}
	}
	if !found || snapshot.Local != operator {
		t.Fatalf("incorrect live status %+v", snapshot)
	}
	queue := func(args ...string) string {
		t.Helper()
		return native(t, true, append([]string{"queue", "--state", lab.owner, "--gate", gate.ID.String()}, args...)...)
	}
	for _, outcome := range []string{"deny", "approve"} {
		dir := t.TempDir()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		t.Cleanup(cancel)
		cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "request", "--state", dir, "--name", outcome, "--circle", lab.did, "--gate", addr, "--listen", loopback, "--seconds", "15")
		done := make(chan error, 1)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		must(t, cmd.Start())
		go func() { done <- cmd.Wait() }()
		fp := strings.Fields(wait("Join request "))[0]
		if !strings.Contains(queue("list"), fp+" "+outcome) {
			t.Fatal("pending request missing")
		}
		if outcome == "deny" {
			queue("deny", fp)
			if err := <-done; err == nil || ctx.Err() != nil {
				t.Fatalf("denial: %v", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "node")); !os.IsNotExist(err) {
				t.Fatal("denied device was installed")
			}
			continue
		}
		// Approve using a successor key. The applicant starts with
		// just the circle DID and must recover the history from the proof.
		native(t, true, "circle", "rotate", "--state", lab.owner, "--passphrase-file", lab.pass)
		eventually(t, func() bool {
			return strings.Contains(native(t, true, "circle", "list", "--state", lab.root), "handovers=1")
		})
		queue("approve", fp, "--passphrase-file", lab.pass)
		must(t, <-done)
		if !strings.Contains(native(t, true, "circle", "list", "--state", dir), "handovers=1") {
			t.Fatal("missing approval handover")
		}
		leaf, _ := nativeNode(t, dir)
		leaf("Authenticated gate ")
		leaf("Sync ")
		leaf("Reserved ")
		if got := native(t, true, "circle", "list", "--state", dir); !strings.Contains(got, "100.64.0.2/24") || !strings.Contains(got, "owner=false") {
			t.Fatal(got)
		}
	}
}

func TestOwnerQueue(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "owner")
	pass := filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("example"), 0600))
	native(t, true, "circle", "init", "--name", "local", "--device", "desk", "--state", root, "--passphrase-file", pass, "--listen", loopback)
	raw, err := os.ReadFile(filepath.Join(root, "node", "cert.cbor"))
	must(t, err)
	owner, err := cert.Unmarshal(raw)
	must(t, err)
	if owner.Payload.Cmd != cert.CmdMember {
		t.Fatal("key custody granted administrator powers to the unattended device")
	}
	wait, _ := nativeNode(t, root, "--queue")
	addr, err := peer.AddrInfoFromString(wait("Listening "))
	must(t, err)
	txt := native(t, true, "announce-txt", "--state", root, "gate.example.org")
	if !strings.Contains(txt, "peer="+addr.ID.String()+"; ns="+owner.Payload.Sub) {
		t.Fatal(txt)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	applicant := node(t)
	must(t, applicant.Connect(ctx, *addr))
	key, err := applicant.ID().ExtractPublicKey()
	must(t, err)
	pub, err := key.Raw()
	must(t, err)
	req := admission.JoinRequest{DevicePub: pub, Name: "worker"}
	resp, err := admission.Request(ctx, applicant, addr.ID, req)
	must(t, err)
	if resp.Status != admission.StatusPending {
		t.Fatal(resp.Status)
	}
	fp := admission.Fingerprint(pub)
	if !strings.Contains(native(t, true, "queue", "--state", root, "list"), fp) {
		t.Fatal("missing applicant")
	}
	native(t, true, "queue", "--state", root, "approve", fp, "--passphrase-file", pass, "--no-overlay")
	resp, err = admission.Request(ctx, applicant, addr.ID, req)
	must(t, err)
	if resp.Status != admission.StatusApproved {
		t.Fatal(resp.Status)
	}
	adm, err := circle.UnmarshalAdmission(resp.Cert)
	must(t, err)
	must(t, adm.Verify(pub, time.Now()))
	if adm.IP != "" || adm.Circle != owner.Payload.Sub {
		t.Fatal("wrong admission terms")
	}
}
