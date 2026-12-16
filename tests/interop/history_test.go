package interop

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
)

type meshRecords struct {
	Admissions [][]byte `cbor:"a"`
	Cuts       [][]byte `cbor:"r"`
	Handovers  [][]byte `cbor:"h"`
}

func (f meshFixture) savedRoster(t *testing.T) meshRecords {
	t.Helper()
	var snapshot struct {
		Circle meshRecords `cbor:"circle"`
	}
	raw, err := os.ReadFile(filepath.Join(f.storeDir, "mesh.cbor"))
	must(t, err)
	must(t, cbor.Unmarshal(raw, &snapshot))
	return snapshot.Circle
}

func (f meshFixture) rotate(t *testing.T, signer ed25519.PrivateKey, prev *statement.Statement, compromised bool) (ed25519.PrivateKey, *statement.Statement, []byte) {
	t.Helper()
	pub, next, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	h, err := statement.Handover(signer, pub, f.did, compromised, time.Now().Add(-10*time.Second), prev)
	must(t, err)
	raw, err := h.Bytes()
	must(t, err)
	return next, h, raw
}

func TestMeshKeyHistory(t *testing.T) {
	f := newMeshFixture(t)
	wait, stop := f.start()
	wait("Authenticated anchor ", "Member other ")
	next, clean, first := f.rotate(t, f.signer, nil, false)
	f.gossip.PublishHandover(f.did, first)
	eventually(t, func() bool { return len(f.savedRoster(t).Handovers) == 1 })

	// Both the Rust device and the Go peer were admitted before rotation.
	// A removal by the new issuer withdraws the third device immediately.
	cut, err := circle.RevokeIn(next, clean, f.did, f.second.Payload.Aud, time.Unix(clean.Payload.Iat, 0))
	must(t, err)
	raw, err := cut.Marshal()
	must(t, err)
	f.gossip.PublishStatements(f.did, nil, [][]byte{raw})
	wait("Withdrawn " + f.other.ID().String())

	// Compromise disqualifies the removal itself. The prior fact wins again.
	current, latest, second := f.rotate(t, next, clean, true)
	f.gossip.PublishHandover(f.did, second)
	wait("Member other ")
	if r := f.savedRoster(t); len(r.Cuts) != 0 || len(r.Handovers) != 2 {
		t.Fatal("compromised issuer's cut remained or history missing")
	}
	stop()
	eventually(t, func() bool { return len(f.anchor.Network().ConnsToPeer(f.local)) == 0 })
	wait, stop = f.start()
	defer stop()
	wait("Member other ", "Authenticated anchor ")

	// Replays, a fork and a wrong signer cannot change the known branch.
	_, _, fork := f.rotate(t, f.signer, nil, true)
	_, _, wrong := f.rotate(t, next, nil, true)
	for _, tip := range [][]byte{first, fork, wrong} {
		f.gossip.PublishHandover(f.did, tip)
	}
	retired, err := circle.Revoke(f.signer, f.second.Payload.Aud, time.Now())
	must(t, err)
	stale, err := retired.Marshal()
	must(t, err)
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	issue := func(key ed25519.PrivateKey, h *statement.Statement, name string) []byte {
		c, err := cert.IssueAs(key, h, f.did, pub, cert.CmdMember, cert.Meta{Name: name}, time.Now().Add(-time.Second), time.Hour)
		must(t, err)
		b, err := c.Marshal()
		must(t, err)
		return b
	}
	valid := issue(current, latest, "fresh")
	f.gossip.PublishStatements(f.did, [][]byte{issue(f.signer, nil, "late"), issue(next, clean, "leaked"), valid}, [][]byte{raw, stale})
	wait("Member fresh ")
	r := f.savedRoster(t)
	if len(r.Cuts) != 0 || len(r.Handovers) != 2 || !bytes.Equal(r.Handovers[1], second) || len(r.Admissions) != 4 {
		t.Fatalf("wrong roster after replay: %d cuts, %d handovers, %d admissions", len(r.Cuts), len(r.Handovers), len(r.Admissions))
	}
}

func TestMeshRotatedInput(t *testing.T) {
	f := newMeshFixture(t)
	next, first, _ := f.rotate(t, f.signer, nil, false)
	current, latest, tip := f.rotate(t, next, first, false)
	// Only the latest statement is present. Its signed proof supplies the rest.
	must(t, circle.SaveHandovers(filepath.Dir(f.rosterPath), []*statement.Statement{latest}))
	pub, err := f.local.ExtractPublicKey()
	must(t, err)
	key, err := pub.Raw()
	must(t, err)
	own, err := cert.IssueAs(current, latest, f.did, key, cert.CmdMember, cert.Meta{Name: "rotated"}, time.Now().Add(-time.Second), time.Hour)
	must(t, err)
	must(t, f.stateDir.SaveCert(own))
	wait, stop := f.start()
	defer stop()
	wait("Authenticated anchor ", "Member other ")
	r := f.savedRoster(t)
	if len(r.Handovers) != 2 || !bytes.Equal(r.Handovers[1], tip) {
		t.Fatal("did not recover complete history")
	}
}

// The Go responder returns just the handovers when it can no longer
// accept our admission. Gossip cannot reach the disconnected client.
func TestMeshHistoryRefusal(t *testing.T) {
	f := newMeshFixture(t)
	_, comp, tip := f.rotate(t, f.signer, nil, true)
	_, err := f.anchorTable.AddHandover(f.did, comp)
	must(t, err)
	wait, stop := f.start()
	defer stop()
	wait("Listening ")
	eventually(t, func() bool {
		r := f.savedRoster(t)
		return len(r.Handovers) == 1 && bytes.Equal(r.Handovers[0], tip) && len(r.Admissions) == 0
	})
}

// A compromised issuer disqualifies our local admission. Keep the
// history available for inspection and subsequent re-enrollment.
func TestNativeHandoverStop(t *testing.T) {
	f := newMeshFixture(t)
	dir := t.TempDir()
	root := filepath.Join(dir, "native")
	device := native(t, true, "device", "--state", root)
	key, err := did.KeyFor(device)
	must(t, err)
	own, err := cert.Issue(f.signer, key, cert.CmdMember, cert.Meta{Name: "native"}, time.Now().Add(-time.Minute), time.Hour)
	must(t, err)
	raw, err := own.Marshal()
	must(t, err)
	pin := f.anchor.Addrs()[0].String() + "/p2p/" + f.anchor.ID().String()
	data, err := json.Marshal(circle.Bundle{Config: circle.Config{Name: "lab", DID: f.did, Gates: []string{pin}}, Admission: raw})
	must(t, err)
	path := filepath.Join(dir, "native.bundle")
	must(t, os.WriteFile(path, data, 0600))
	native(t, true, "join", "--state", root, "--listen", loopback, path)
	_, comp, _ := f.rotate(t, f.signer, nil, true)
	_, err = f.anchorTable.AddHandover(f.did, comp)
	must(t, err)
	for i := 0; i < 2; i++ {
		out := native(t, false, "up", "--state", root, "--no-tun")
		if !strings.Contains(out, "local admission") {
			t.Fatal(out)
		}
	}
	out := native(t, true, "circle", "list", "--state", root)
	if !strings.Contains(out, "handovers=1") || strings.Contains(out, device) {
		t.Fatal(out)
	}
}

func TestMeshRotatedDelegation(t *testing.T) {
	f := newMeshFixture(t)
	next, clean, _ := f.rotate(t, f.signer, nil, false)
	_, err := f.anchorTable.AddHandover(f.did, clean)
	must(t, err)
	wait, stop := f.start()
	defer stop()
	wait("Authenticated anchor ", "Member other ")
	admin, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	leaf, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	at := time.Unix(clean.Payload.Iat, 0)
	parent, err := cert.IssueAsDel(next, clean, f.did, admin, cert.CmdAdmin, cert.Meta{Name: "admin"}, at, time.Hour, 2)
	must(t, err)
	child, err := cert.IssueAs(signer, parent.Stmt, f.did, leaf, cert.CmdMember, cert.Meta{Name: "leaf"}, at, time.Hour)
	must(t, err)
	p, err := parent.Marshal()
	must(t, err)
	c, err := child.Marshal()
	must(t, err)
	f.gossip.PublishStatements(f.did, [][]byte{c, p}, nil)
	wait("Member admin ", "Member leaf ")
	cut, err := circle.RevokeIn(signer, parent.Stmt, f.did, child.Payload.Aud, at)
	must(t, err)
	raw, err := cut.Marshal()
	must(t, err)
	f.gossip.PublishStatements(f.did, nil, [][]byte{raw})
	wait("Withdrawn ")
	if r := f.savedRoster(t); len(r.Cuts) != 1 || len(r.Admissions) != 5 {
		t.Fatal("missing delegated removal or proof")
	}
	_, _, comp := f.rotate(t, next, clean, true)
	f.gossip.PublishHandover(f.did, comp)
	wait("Withdrawn ")
	if r := f.savedRoster(t); len(r.Cuts) != 0 || len(r.Admissions) != 3 || len(r.Handovers) != 2 {
		t.Fatal("compromised delegation or removal survived")
	}
}
