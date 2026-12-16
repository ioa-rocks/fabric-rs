package interop

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
)

func TestDelegatedAdmission(t *testing.T) {
	dir := t.TempDir()
	owner, desk, leaf := filepath.Join(dir, "owner"), filepath.Join(dir, "desk"), filepath.Join(dir, "leaf")
	pass := filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("for testing"), 0600))
	manage := func(args ...string) {
		t.Helper()
		native(t, true, append([]string{"circle", "--state", owner, "--passphrase-file", pass}, args...)...)
	}
	manage("init", "--name", "lab", "--device", "owner", "--listen", loopback)
	deskID := native(t, true, "device", "--state", desk)
	leafID := native(t, true, "device", "--state", leaf)
	adminFile, childFile := filepath.Join(dir, "admin"), filepath.Join(dir, "child")
	manage("admit", deskID, "--role", "admin", "--name", "desk", "--delegate-subnet", "100.64.0.128/26", "--out", adminFile)
	native(t, true, "join", "--state", desk, adminFile, "--listen", loopback)
	wait, stopOwner := nativeNode(t, owner, "--listed")
	addr := wait("Listening ")
	issue := func(success bool, ip string) {
		t.Helper()
		native(t, success, "circle", "admit", "--delegated", "--state", desk, leafID, "--name", "leaf", "--gate", addr, "--ip", ip, "--out", childFile)
	}
	issue(false, "100.64.0.7")
	issue(true, "100.64.0.130")
	bundle, err := circle.ReadBundle(childFile)
	must(t, err)
	child, err := bundle.DeviceAdmission()
	must(t, err)
	pub, err := did.KeyFor(leafID)
	must(t, err)
	must(t, child.Verify(pub, time.Now()))
	if child.Stmt.Parent() == nil || child.Stmt.Payload.Iss != deskID || child.IP != "100.64.0.130/24" || bundle.HasKey() {
		t.Fatal("lost delegation, address or key isolation")
	}
	native(t, true, "join", "--state", leaf, childFile, "--listen", loopback)
	native(t, false, "circle", "admit", "--delegated", "--state", leaf, deskID, "--name", "outside", "--no-overlay", "--out", filepath.Join(dir, "escape"))
	peer, stopLeaf := nativeProcess(t, leaf, true)
	peer("Authenticated owner ")
	wait("Authenticated leaf ")
	wait("Sync ")
	manage("revoke", deskID)
	wait("Withdrawn ")
	wait("Withdrawn ")
	stopLeaf()
	stopOwner()
	manage("restore", deskID, "--out", filepath.Join(dir, "restore"))
	if status := native(t, true, "circle", "list", "--state", owner); !strings.Contains(status, "desk ") || strings.Contains(status, "leaf ") {
		t.Fatalf("old branch revived: %s", status)
	}
	restarted, _ := nativeNode(t, owner)
	restarted("Listening ")
	if status := native(t, true, "status", "--state", owner); strings.Contains(status, leafID) {
		t.Fatal("old branch revived across restart")
	}

	// A delegated removal is meaningful only for descendants of its proof.
	native(t, true, "circle", "revoke", "--delegated", "--state", desk, leafID)
	raw, err := os.ReadFile(filepath.Join(desk, "node", "roster.cbor"))
	must(t, err)
	var set struct {
		Cuts [][]byte `cbor:"r"`
	}
	must(t, cbor.Unmarshal(raw, &set))
	if len(set.Cuts) != 1 {
		t.Fatal("missing delegated cut")
	}
	cut, err := statement.Decode(set.Cuts[0])
	must(t, err)
	roster := circle.NewRoster(statement.NewDIDRoot(bundle.Config.DID))
	roster, _, err = roster.Add(child.Stmt, time.Now())
	must(t, err)
	if _, ok := roster.Live(leafID, time.Now()); !ok {
		t.Fatal("Go rejected initial delegation")
	}
	roster, _, err = roster.AddRevocation(cut)
	must(t, err)
	if _, ok := roster.Live(leafID, time.Now()); ok || roster.Removed(leafID) {
		t.Fatal("Go did not limit the removal to the delegation")
	}
}

func TestGoDelegation(t *testing.T) {
	root, owner, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	desk, admin, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	dir := t.TempDir()
	state := filepath.Join(dir, "state")
	device := native(t, true, "device", "--state", state)
	circleID := did.ForKey(root)
	now := time.Now().Add(-time.Minute)
	resource := statement.Resource{Kind: "*", Name: "*", Sub: "*"}
	parent := func(verbs []string, depth int, scope statement.Resource) *statement.Statement {
		st, err := statement.Sign(owner, statement.Payload{Aud: did.ForKey(desk), Sub: circleID, Res: []statement.Resource{scope}, Verbs: verbs, Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(time.Hour).Unix(), Meta: &statement.Meta{Name: "admin", Prefix: "100.67.0.128/25"}, Del: depth}, nil)
		must(t, err)
		return st
	}
	verbs := []string{"member", "admin", "tun", "host"}
	good := parent(verbs, 2, resource)
	makeChild := func(proof *statement.Statement, ip string) []byte {
		st, err := statement.Sign(admin, statement.Payload{Aud: device, Sub: circleID, Res: []statement.Resource{resource}, Verbs: []string{"member", "tun"}, Meta: &statement.Meta{Name: "leaf", IP: ip}, Iat: now.Unix(), Nbf: now.Unix(), Exp: now.Add(2 * time.Hour).Unix(), Del: 1}, proof)
		must(t, err)
		raw, err := st.Bytes()
		must(t, err)
		return raw
	}
	install := func(raw []byte, want bool) {
		t.Helper()
		data, err := json.Marshal(circle.Bundle{Config: circle.Config{Name: "lab", DID: circleID, Prefix: "100.67.0.0/24"}, Admission: raw})
		must(t, err)
		path := filepath.Join(dir, "test.bundle")
		must(t, os.WriteFile(path, data, 0600))
		native(t, want, "join", "--state", state, path)
	}
	const ip = "100.67.0.140/24"
	install(makeChild(parent([]string{"member", "tun"}, 2, resource), ip), false)
	install(makeChild(parent(verbs, 1, resource), ip), false)
	install(makeChild(parent([]string{"member", "admin"}, 2, resource), ip), false)
	install(makeChild(parent(verbs, 2, statement.Resource{Kind: "role", Name: "member"}), ip), false)
	install(makeChild(good, "100.67.0.2/24"), false)
	install(makeChild(good, ip), true)
	status := native(t, true, "circle", "list", "--state", state)
	if !strings.Contains(status, "expires="+strconv.FormatInt(now.Add(time.Hour).Unix(), 10)) || !strings.Contains(status, ip) {
		t.Fatal(status)
	}
}
