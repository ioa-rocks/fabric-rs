package interop

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
	"ioa.rocks/fabric/vault/bucket"
	"ioa.rocks/fabric/vault/daemon"
	"ioa.rocks/fabric/vault/store"
)

func (lab vaultLab) manage(t *testing.T, ok bool, args ...string) string {
	t.Helper()
	return native(t, ok, append([]string{"circle", "--state", lab.root, "--passphrase-file", lab.pass}, args...)...)
}

func TestNativeRotation(t *testing.T) {
	dir := t.TempDir()
	lab := newVault(t)
	old := lab.manage(t, true, "list")
	wrong := filepath.Join(dir, "wrong")
	must(t, os.WriteFile(wrong, []byte("not it"), 0600))
	native(t, false, "circle", "rotate", "--state", lab.root, "--passphrase-file", wrong)
	if lab.manage(t, true, "list") != old {
		t.Fatal("failed rotation changed roster")
	}
	wait, stop := nativeNode(t, lab.root)
	gate := wait("Listening ")
	leaf := filepath.Join(dir, "leaf")
	device := native(t, true, "device", "--state", leaf)
	file := filepath.Join(dir, "admission")
	lab.manage(t, true, "admit", device, "--name", "leaf", "--out", file, "--gate", gate)
	native(t, true, "join", "--state", leaf, file, "--listen", loopback)
	leafWait, leafStop := nativeNode(t, leaf)
	leafWait("Authenticated desk ")
	wait("Authenticated leaf ")
	if out := lab.manage(t, true, "rotate"); !strings.Contains(out, "Go Vault cannot verify successor signatures") {
		t.Fatal("missing Vault compatibility warning", out)
	}
	eventually(t, func() bool {
		return strings.Contains(native(t, true, "circle", "list", "--state", leaf), "handovers=1")
	})
	leafStop()
	renewed := filepath.Join(dir, "renewed")
	lab.manage(t, true, "renew", device, "--out", renewed, "--gate", gate)
	b, err := circle.ReadBundle(renewed)
	must(t, err)
	if len(b.Handovers) != 1 || !strings.Contains(old, b.Config.DID) {
		t.Fatal("missing handover or changed DID")
	}
	tip, err := statement.Decode(b.Handovers[0])
	must(t, err)
	roots, err := statement.NewDIDRootWith(b.Config.DID, tip)
	must(t, err)
	admission, err := b.DeviceAdmission()
	must(t, err)
	key, err := did.KeyFor(device)
	must(t, err)
	must(t, admission.Verify(key, time.Now()))
	if roots.CurrentDID() != admission.Stmt.Payload.Iss {
		t.Fatal("renewal by retired key")
	}
	native(t, true, "join", "--state", leaf, renewed)
	leafWait, leafStop = nativeNode(t, leaf)
	leafWait("Authenticated desk ")
	leafStop()
	stop()
	lab.manage(t, true, "revoke", device)
	if strings.Contains(lab.manage(t, true, "list"), device) {
		t.Fatal("removal after rotation ignored")
	}
	lab.manage(t, true, "restore", device, "--out", filepath.Join(dir, "restored"))
	out := filepath.Join(dir, "export")
	lab.manage(t, true, "export", "--out", out)
	second := filepath.Join(dir, "second")
	native(t, true, "join", "--state", second, "--owner-name", "second", "--passphrase-file", lab.pass, out, "--listen", loopback)
	copy := vaultLab{root: second, pass: lab.pass}
	if !strings.Contains(copy.manage(t, true, "list"), "owner=true") {
		t.Fatal("missing successor key")
	}
	copy.manage(t, true, "expiring", "--days", "400", "--renew")
	if _, err := os.Stat(filepath.Join(lab.root, "node", "circles", "lab", "user.key.age")); !os.IsNotExist(err) {
		t.Fatal("retired container remained")
	}
}

func TestVaultRotation(t *testing.T) {
	lab := newVault(t)
	held, err := circle.Open(filepath.Join(lab.root, "node", "circles", "lab"))
	must(t, err)
	old, err := held.Unlock("dispose")
	must(t, err)
	var info daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "create", "photos")), &info))
	stop := lab.start(t)
	lab.manage(t, true, "rotate")
	eventually(t, func() bool {
		var status struct{ Handovers int }
		must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root)), &status))
		return status.Handovers == 1
	})
	prior := bucket.DefaultPolicy(info.ID)
	stale, err := store.SignPolicyRevision(old, prior, func(p *bucket.Policy) { p.Copies = 10 })
	must(t, err)
	if _, err := lab.api.SetPolicy(info.ID, stale); err == nil {
		t.Fatal("retired owner changed policy")
	}
	lab.cmd(t, true, "policy", "photos", "set", "copies=5")
	lab.cmd(t, true, "create", "new")
	stop()
	if out := lab.cmd(t, true, "list"); !strings.Contains(out, info.ID) || !strings.Contains(out, "new") {
		t.Fatal(out)
	}
}

func TestRotationWorker(t *testing.T) {
	lab := newVault(t)
	dir := t.TempDir()
	makeKey := func(name string) (string, string) {
		path := filepath.Join(dir, name+".key")
		out := lab.manage(t, true, "grant", "new", "--label", name, "--out", path, "--res", "subject:jobs", "--verbs", "claim")
		return path, strings.Fields(out)[0]
	}
	check := func(file string, ok bool) {
		lab.manage(t, ok, "grant", "check", file, "--subject", "subject:jobs", "--verb", "claim")
	}
	original, id := makeKey("first")
	lab.manage(t, true, "rotate")
	check(original, true)
	second, _ := makeKey("second")
	check(second, true)
	lab.manage(t, true, "grant", "revoke", id)
	check(original, false)
	lab.manage(t, true, "rotate", "--compromised")
	check(second, false)
	// The compromised key's revocation of an older grant was invalidated.
	check(original, true)
	third, _ := makeKey("third")
	check(third, true)
}

func TestNativeCompromise(t *testing.T) {
	dir := t.TempDir()
	lab := newVault(t)
	wait, stop := nativeNode(t, lab.root)
	defer stop()
	gate := wait("Listening ")
	leaf := filepath.Join(dir, "leaf")
	device := native(t, true, "device", "--state", leaf)
	install := func(file string) {
		lab.manage(t, true, "admit", device, "--name", "leaf", "--out", file, "--gate", gate)
		native(t, true, "join", "--state", leaf, file, "--listen", loopback)
	}
	original := filepath.Join(dir, "original")
	install(original)
	// This daemon must stop of its own accord when the owner
	// invalidates the key that issued the leaf's admission.
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "up", "--state", leaf, "--no-tun")
	var log strings.Builder
	cmd.Stdout = &log
	cmd.Stderr = &log
	must(t, cmd.Start())
	finished := make(chan error, 1)
	go func() { finished <- cmd.Wait() }()
	wait("Authenticated leaf ")
	out := lab.manage(t, true, "rotate", "--compromised")
	if !strings.Contains(out, "Withdrawn "+device) {
		t.Fatal(out)
	}
	wait("Withdrawn ")
	select {
	case err := <-finished:
		if err == nil || !strings.Contains(log.String(), "local admission revoked") {
			t.Fatalf("expected withdrawal: %v %s", err, log.String())
		}
	case <-time.After(6 * time.Second):
		t.Fatal("leaf did not learn compromise")
	}
	native(t, false, "join", "--state", leaf, original)
	native(t, false, "up", "--state", leaf, "--no-tun")
	install(filepath.Join(dir, "replacement"))
	leafWait, _ := nativeNode(t, leaf)
	leafWait("Authenticated desk ")
	wait("Authenticated leaf ")
}

func TestVaultOwnerRecovery(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	var info daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "create", "album")), &info))
	const contents = "private bytes stay on disk"
	obj, err := lab.api.Put(info.ID, "picture", strings.NewReader(contents), nil)
	must(t, err)
	lab.manage(t, true, "rotate", "--compromised")
	awaitVault(t, "locally quarantined catalog", func() bool {
		list, err := lab.api.Buckets()
		return err == nil && len(list) == 0
	})
	if _, err := lab.api.Get(info.ID, obj.ID); err == nil {
		t.Fatal("quarantined bucket accessible")
	}
	if _, err := lab.api.Reclaim(false); err == nil {
		t.Fatal("reclaimed with a quarantined bucket")
	}
	var reviews []struct {
		Digest  string
		Blocked bool
		Policy  bucket.Policy
	}
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "recover")), &reviews))
	if len(reviews) != 1 || !reviews[0].Blocked || reviews[0].Policy.Bucket != info.ID || len(reviews[0].Digest) != 64 {
		t.Fatal(reviews)
	}
	lab.cmd(t, false, "recover", "--approve", strings.Repeat("0", 64))
	lab.cmd(t, true, "recover", "--approve", reviews[0].Digest)
	lab.cmd(t, false, "recover", "--approve", reviews[0].Digest)
	stop()
	if out := lab.cmd(t, true, "recover"); out != "[]" {
		t.Fatal(out)
	}
	lab.start(t)
	reader, err := lab.api.Get(info.ID, obj.ID)
	must(t, err)
	checkBody(t, reader, []byte(contents))
}

func TestVaultRotationSync(t *testing.T) {
	lab, leaf, b := vaultPair(t)
	leaf.start(t)
	awaitVault(t, "initial catalog", func() bool {
		list, err := leaf.api.Buckets()
		return err == nil && len(list) == 1
	})
	lab.manage(t, true, "rotate")
	eventually(t, func() bool {
		return strings.Contains(native(t, true, "circle", "list", "--state", leaf.root), "handovers=1")
	})
	_, err := lab.api.Put(b.ID, "after", strings.NewReader("after rotation"), nil)
	must(t, err)
	awaitVault(t, "edits under unchanged cached policy", func() bool {
		list, err := leaf.api.List(b.ID, nil)
		return err == nil && len(list) == 1
	})
	var reviews []struct {
		Digest  string
		Blocked bool
	}
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "recover")), &reviews))
	if len(reviews) != 1 || reviews[0].Blocked {
		t.Fatal(reviews)
	}
	lab.cmd(t, true, "policy", "docs", "set", "copies=8")
	lab.cmd(t, false, "recover", "--approve", reviews[0].Digest)
	awaitVault(t, "successor policy", func() bool {
		var p bucket.Policy
		out := leaf.cmd(t, true, "policy", b.ID)
		must(t, json.Unmarshal([]byte(out), &p))
		return p.Copies == 8
	})
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "recover")), &reviews))
	if len(reviews) != 1 {
		t.Fatal(reviews)
	}
	lab.cmd(t, true, "recover", "--approve", reviews[0].Digest)
	awaitVault(t, "successor genesis endorsement", func() bool {
		return strings.TrimSpace(leaf.cmd(t, true, "recover")) == "[]"
	})
}

func TestNativeOwnerRefresh(t *testing.T) {
	lab := newVault(t)
	dir := t.TempDir()
	other := vaultLab{root: filepath.Join(dir, "other"), pass: lab.pass}
	install := func(file string, ok bool) {
		native(t, ok, "join", "--state", other.root, "--owner-name", "other", "--listen", loopback, "--passphrase-file", other.pass, file)
	}
	first := filepath.Join(dir, "first")
	lab.manage(t, true, "export", "--out", first)
	install(first, true)
	device := native(t, true, "device", "--state", other.root)
	other.cmd(t, true, "create", "local")
	before, err := os.ReadFile(filepath.Join(other.root, "node", "config.json"))
	must(t, err)
	lab.manage(t, true, "rotate")
	fresh := filepath.Join(dir, "fresh")
	lab.manage(t, true, "export", "--out", fresh)
	install(fresh, true)
	install(first, false)
	after, err := os.ReadFile(filepath.Join(other.root, "node", "config.json"))
	must(t, err)
	if string(before) != string(after) || device != native(t, true, "device", "--state", other.root) {
		t.Fatal("owner refresh replaced node identity or settings")
	}
	if out := other.cmd(t, true, "list"); !strings.Contains(out, "local") {
		t.Fatal(out)
	}
	other.cmd(t, true, "policy", "local", "set", "copies=4")
}

func TestNativeOfflineCompromise(t *testing.T) {
	gate := newGateLab(t)
	owner := vaultLab{root: gate.owner, pass: gate.pass}
	dir := t.TempDir()
	wait, stop := nativeNode(t, gate.root, "--listed")
	pin := wait("Listening ")
	stop()
	leaf := filepath.Join(dir, "leaf")
	device := native(t, true, "device", "--state", leaf)
	owner.manage(t, true, "admit", device, "--name", "leaf", "--gate", pin, "--out", leaf+".bundle")
	native(t, true, "join", "--state", leaf, leaf+".bundle", "--listen", loopback)

	owner.manage(t, true, "rotate", "--compromised")
	id := native(t, true, "device", "--state", gate.root)
	bundle := filepath.Join(dir, "gate.bundle")
	owner.manage(t, true, "admit", id, "--name", "gate", "--role", "gate", "--out", bundle)
	native(t, true, "join", "--state", gate.root, bundle)
	wait, _ = nativeNode(t, gate.root, "--listed")
	wait("Listening ")
	for range 2 {
		if out := native(t, false, "up", "--state", leaf, "--no-tun"); !strings.Contains(out, "local admission") {
			t.Fatal(out)
		}
	}
	out := native(t, true, "circle", "list", "--state", leaf)
	if !strings.Contains(out, "handovers=1") || strings.Contains(out, device) || strings.Contains(out, id) {
		t.Fatal(out)
	}
}
