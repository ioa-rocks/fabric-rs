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

	astral "ioa.rocks/fabric/astral/daemon"
	vault "ioa.rocks/fabric/vault/daemon"
)

type activeCircle struct {
	Local, Circle string
	Listening     []string
	Listed        bool
	Members       []struct{ Name string }
}

func circleStatus(t *testing.T, root, label string) activeCircle {
	t.Helper()
	args := []string{"status", "--state", root}
	if label != "" {
		args = append(args, "--in-circle", label)
	}
	var status activeCircle
	eventually(t, func() bool {
		status = activeCircle{}
		must(t, json.Unmarshal([]byte(native(t, true, args...)), &status))
		return len(status.Listening) > 0
	})
	return status
}

func TestNativeMultipleCircles(t *testing.T) {
	a, b := newVault(t), newVault(t)
	dir := t.TempDir()
	team := func(ok bool, args ...string) string {
		t.Helper()
		return a.manage(t, ok, append([]string{"--in-circle", "team"}, args...)...)
	}
	// The local label is independent of the name on the wire. Even
	// identical circle names may have different owners and data.
	team(true, "init", "--name", "lab", "--device", "desk", "--listen", loopback)
	if out := a.manage(t, true, "held"); !strings.Contains(out, "home ") || !strings.Contains(out, "team ") {
		t.Fatal(out)
	}
	native(t, false, "circle", "list", "--state", a.root, "--in-circle", "../team")
	paths := native(t, true, "up", "--state", a.root, "--paths")
	if strings.Count(paths, "input\t") != 2 || strings.Count(paths, "state\t") != 2 {
		t.Fatal(paths)
	}

	a.cmd(t, true, "create", "private")
	a.cmd(t, true, "--in-circle", "team", "create", "shared")
	wait, stop := nativeNode(t, a.root, "--listed")
	wait("Listening ")
	wait("Listening ")
	home, shared := circleStatus(t, a.root, ""), circleStatus(t, a.root, "team")
	if home.Local != shared.Local || home.Circle == shared.Circle || !home.Listed || shared.Listed {
		t.Fatalf("wrong identity or gate policy %+v %+v", home, shared)
	}
	team(false, "retire")
	native(t, false, "up", "--state", a.root, "--no-tun")
	join := func(path, name string, teamMember bool) string {
		device := native(t, true, "device", "--state", path)
		label := home
		if teamMember {
			label = shared
		}
		pin := label.Listening[0] + "/p2p/" + label.Local
		file := filepath.Join(dir, name+".bundle")
		args := []string{"admit", device, "--name", name, "--out", file, "--gate", pin}
		if teamMember {
			team(true, args...)
		} else {
			a.manage(t, true, args...)
		}
		// Wait until the listener has merged its CLI roster. A dark
		// listener rejects earlier dials before the Fabric handshake.
		wait("Member " + name + " ")
		return file
	}
	other := filepath.Join(dir, "other")
	bundle := join(other, "private-leaf", false)
	native(t, true, "join", "--state", other, bundle, "--listen", loopback)
	_, stopOther := rustJournal(t, other)
	defer stopOther()
	second := join(b.root, "shared-leaf", true)
	native(t, true, "join", "--state", b.root, "--in-circle", "work", second, "--listen", loopback)
	native(t, false, "join", "--state", b.root, "--in-circle", "alias", second)
	native(t, false, "join", "--state", b.root, "--in-circle", "work", bundle)
	waitB, stopB := nativeNode(t, b.root)
	waitB("Authenticated desk ")

	sharedRoot := filepath.Join(b.root, "circles", "work")
	sharedVault := vault.NewClient(filepath.Join(sharedRoot, "store", "vault"))
	privateVault := vault.NewClient(filepath.Join(other, "store", "vault"))
	awaitVault(t, "per-circle catalogs", func() bool {
		shared, err1 := sharedVault.Buckets()
		personal, err2 := privateVault.Buckets()
		return err1 == nil && err2 == nil && len(shared) == 1 && shared[0].Name == "shared" && len(personal) == 1 && personal[0].Name == "private"
	})
	b.cmd(t, false, "--in-circle", "work", "policy", "private")
	if out := b.cmd(t, true, "list"); strings.Contains(out, "shared") {
		t.Fatal(out)
	}
	sharedOwner := filepath.Join(a.root, "circles", "team")
	journal := func(root string) *astral.Client { return astral.NewClient(filepath.Join(root, "store", "astral")) }
	const queue = "subject:queues/team"
	must(t, journal(sharedOwner).Declare(queue, "shared", nil))
	awaitPlacement(t, journal(sharedRoot), queue, 1)
	for _, p := range []string{a.root, b.root, other} {
		if out := native(t, true, "astral", "--state", p, "status"); strings.Contains(out, queue) {
			t.Fatal(out)
		}
	}
	// A Go peer with a normal single-circle admission also joins the
	// secondary listener. Its roster must stay out of the home mesh.
	goPeer := filepath.Join(dir, "go")
	goBundle := join(goPeer, "go-leaf", true)
	native(t, true, "join", "--state", goPeer, goBundle, "--listen", loopback)
	remote, _ := runGoJournal(t, goPeer, newGoMember(t, sharedOwner, goPeer, false))
	awaitPlacement(t, remote, queue, 1)
	if out := a.manage(t, true, "list"); strings.Contains(out, "shared-leaf") || strings.Contains(out, "go-leaf") {
		t.Fatal(out)
	}
	if out := team(true, "list"); strings.Contains(out, "private-leaf") {
		t.Fatal(out)
	}

	bID := native(t, true, "device", "--state", b.root)
	team(true, "rotate")
	eventually(t, func() bool { return strings.Contains(b.manage(t, true, "--in-circle", "work", "list"), "handovers=1") })
	team(true, "revoke", bID)
	eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(sharedRoot, "store", "control.sock"))
		return os.IsNotExist(err)
	})
	if got := circleStatus(t, b.root, ""); got.Circle == shared.Circle || len(got.Members) != 1 {
		t.Fatal(got)
	}
	stopB()
	stopOther()
	stop()
	team(true, "retire")
	if paths := native(t, true, "up", "--state", a.root, "--paths"); strings.Contains(paths, sharedOwner) {
		t.Fatal(paths)
	}
	wait, stop = nativeNode(t, a.root)
	wait("Listening ")
	native(t, false, "status", "--state", a.root, "--in-circle", "team")
	stop()
	team(true, "resume")
	if out := a.cmd(t, true, "--in-circle", "team", "list"); !strings.Contains(out, "shared") {
		t.Fatal(out)
	}
}

func TestCircleWorkerIsolation(t *testing.T) {
	lab := newVault(t)
	// Both circles have the same device, circle name and subject.
	// Only the root and worker issuer distinguish these requests.
	lab.manage(t, true, "init", "--in-circle", "second", "--name", "lab", "--device", "desk", "--listen", loopback)
	_, stop := nativeNode(t, lab.root)
	defer stop()
	second := filepath.Join(lab.root, "circles", "second")
	eventually(t, func() bool {
		_, err := os.Stat(filepath.Join(second, "store", "control.sock"))
		return err == nil
	})
	const name = "subject:queues/same"
	key := filepath.Join(t.TempDir(), "worker.key")
	lab.manage(t, true, "grant", "new", "--device", "--in-circle", "second", "--label", "reader", "--res", name, "--verbs", "claim", "--out", key)
	lab.manage(t, false, "grant", "check", key, "--subject", name, "--verb", "claim")
	lab.manage(t, true, "grant", "check", key, "--subject", name, "--verb", "claim", "--in-circle", "second")
	for _, root := range []string{lab.root, second} {
		client := astral.NewClient(filepath.Join(root, "store", "astral"))
		must(t, client.Declare(name, "shared", nil))
		label := "private"
		if root == second {
			label = "shared"
		}
		native(t, true, "astral", "append", name, label, "--id", "same", "--state", root)
	}
	args := []string{"astral", "claim", name, "--key", key, "--consumer", "worker", "--state", lab.root}
	native(t, false, args...)
	if out := native(t, true, append(args, "--in-circle", "second")...); !strings.Contains(out, "shared") || strings.Contains(out, "private") {
		t.Fatal(out)
	}
	local := astral.NewClient(filepath.Join(lab.root, "store", "astral"))
	jobs, err := local.Claim(name, "home", 30, 1)
	must(t, err)
	if len(jobs) != 1 || jobs[0].Event.Content != "private" {
		t.Fatal(jobs)
	}
}

func TestSecondaryQueue(t *testing.T) {
	desk, applicant := newVault(t), newVault(t)
	desk.manage(t, true, "init", "--name", "friends", "--device", "desk", "--in-circle", "team", "--listen", loopback)
	native(t, true, "config", "--state", desk.root, "--in-circle", "team", "set", "--queue", "local")
	wait, _ := nativeNode(t, desk.root)
	wait("Listening ")
	wait("Listening ")
	gate := circleStatus(t, desk.root, "team")
	if !gate.Listed || circleStatus(t, desk.root, "").Listed {
		t.Fatal("queue policy leaked")
	}
	addr := gate.Listening[0] + "/p2p/" + gate.Local
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "request", "--state", applicant.root,
		"--in-circle", "work", "--name", "visitor", "--circle", gate.Circle,
		"--gate", addr, "--listen", loopback, "--seconds", "15")
	cmd.Stderr = os.Stderr
	must(t, cmd.Start())
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	fp := strings.Fields(wait("Join request "))[0]
	native(t, false, "queue", "--state", desk.root, "list")
	native(t, true, "queue", "--state", desk.root, "--in-circle", "team", "approve", fp, "--passphrase-file", desk.pass)
	must(t, <-done)
	if out := desk.manage(t, true, "list"); strings.Contains(out, "visitor") {
		t.Fatal(out)
	}
	visitor, _ := nativeNode(t, applicant.root)
	visitor("Authenticated desk ")
	if got := circleStatus(t, applicant.root, "work"); got.Circle != gate.Circle || got.Local != circleStatus(t, applicant.root, "").Local {
		t.Fatalf("wrong device or circle %+v", got)
	}
}
