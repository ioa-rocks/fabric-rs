package interop

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/astral"
	"ioa.rocks/fabric/astral/daemon"
	fabric "ioa.rocks/fabric/daemon"
)

type astralLab struct {
	stop                  func()
	dir, root, pass, addr string
	operator              *daemon.Client
}

func startAstralLab(t *testing.T) *astralLab {
	t.Helper()
	return startAstralLabOn(t, loopback)
}

func startAstralLabOn(t *testing.T, listen string) *astralLab {
	t.Helper()
	dir := t.TempDir()
	root, pass := filepath.Join(dir, "a"), filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("test"), 0600))
	native(t, true, "circle", "init", "--state", root, "--name", "lab", "--device", "desk", "--passphrase-file", pass, "--listen", listen)
	wait, stop := nativeNode(t, root, "--listed")
	addr := wait("Listening ")
	return &astralLab{stop, dir, root, pass, addr, daemon.NewClient(filepath.Join(root, "store", "astral"))}
}

func (l *astralLab) join(t *testing.T, label string) string {
	t.Helper()
	path := filepath.Join(l.dir, label)
	id := native(t, true, "device", "--state", path)
	file := path + ".bundle"
	native(t, true, "circle", "admit", "--state", l.root, "--passphrase-file", l.pass, "--name", label, id, "--out", file, "--gate", l.addr)
	native(t, true, "join", "--state", path, file, "--listen", loopback)
	return path
}

func rustJournal(t *testing.T, path string) (*daemon.Client, func()) {
	t.Helper()
	wait, stop := nativeNode(t, path)
	wait("Authenticated desk ")
	return daemon.NewClient(filepath.Join(path, "store", "astral")), stop
}

// Start Go with a disposable Rust-issued admission and an explicitly
// seeded owner. The daemon must still authenticate and exchange its
// registry over the real loopback transport.
func (l *astralLab) goJournal(t *testing.T, path string) *daemon.Client {
	t.Helper()
	client, _ := l.startGoJournal(t, path, false)
	return client
}

func (l *astralLab) startGoJournal(t *testing.T, path string, listed bool) (*daemon.Client, string) {
	t.Helper()
	return runGoJournal(t, path, newGoMember(t, l.root, path, listed))
}

func runGoJournal(t *testing.T, path string, fd *fabric.Daemon) (*daemon.Client, string) {
	t.Helper()
	journal := filepath.Join(path, "astro")
	ad, err := daemon.New(journal, fd)
	must(t, err)
	meshDone, appDone := make(chan error, 1), make(chan error, 1)
	go func() { meshDone <- fd.Run() }()
	go func() { appDone <- ad.Run() }()
	t.Cleanup(func() {
		ad.Stop()
		if err := <-appDone; err != nil {
			t.Error(err)
		}
		fd.Stop()
		if err := <-meshDone; err != nil {
			t.Error(err)
		}
	})
	client := daemon.NewClient(journal)
	until := time.Now().Add(10 * time.Second)
	for {
		if _, err := client.Status(); err == nil {
			return client, fmt.Sprintf("%s/p2p/%s", fd.Host.Addrs()[0], fd.Host.ID())
		}
		if time.Now().After(until) {
			t.Fatal("Go Astral did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func awaitPlacement(t *testing.T, c *daemon.Client, name string, n int) []astral.Placement {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		status, err := c.Status()
		must(t, err)
		var matches []astral.Placement
		for _, p := range status.Placements {
			if p.Name == name {
				matches = append(matches, p)
			}
		}
		if len(matches) == n {
			return matches
		}
		if time.Now().After(deadline) {
			t.Fatalf("wanted %d placements for %s: %+v", n, name, status)
		}
		time.Sleep(80 * time.Millisecond)
	}
}

func workerClient(t *testing.T, root string, base *daemon.Client, subject, verbs string) *daemon.Client {
	t.Helper()
	key := filepath.Join(t.TempDir(), "key")
	native(t, true, "circle", "grant", "new", "--state", root, "--device", "--out", key, "--res", subject, "--verbs", verbs)
	signer, err := astral.LoadKeyFile(key)
	must(t, err)
	return base.WithKey(signer)
}

func TestAstralMesh(t *testing.T) {
	for _, impl := range []string{"rust", "go"} {
		t.Run(impl, func(t *testing.T) {
			lab := startAstralLab(t)
			root := lab.join(t, "leaf")
			var leaf *daemon.Client
			if impl == "go" {
				leaf = lab.goJournal(t, root)
			} else {
				leaf, _ = rustJournal(t, root)
			}
			for _, side := range []struct {
				host, remote *daemon.Client
				name         string
			}{
				{lab.operator, leaf, "subject:queues/on-desk"},
				{leaf, lab.operator, "subject:queues/on-leaf"},
			} {
				name, host, remote := side.name, side.host, side.remote
				must(t, host.Declare(name, "shared", nil))
				awaitPlacement(t, remote, name, 1)
				caller := workerClient(t, lab.root, remote, name, "publish")
				worker := workerClient(t, lab.root, remote, name, "claim")
				ev := astral.Event{ID: "request", Kind: "request", Content: "work\x00item", ReplyTarget: "subject:results", Source: "cli@forged"}
				id, err := caller.AppendRequest(name, ev)
				must(t, err)
				if id != ev.ID {
					t.Fatal(id)
				}
				wake, err := worker.Wait(name, 1)
				must(t, err)
				if wake != "mail" {
					t.Fatal(wake)
				}
				claims, err := worker.Claim(name, "worker", 10, 1)
				must(t, err)
				if len(claims) != 1 || claims[0].Event.ID != id || !claims[0].Awaited || strings.Contains(claims[0].Event.Source, "forged") {
					t.Fatal(claims)
				}
				reply := astral.Event{Kind: "result", Content: "done\x00yes"}
				if _, err := host.Complete(name, id, reply); err == nil {
					t.Fatal("host completed worker's claim")
				}
				ok, err := worker.Complete(name, id, reply)
				must(t, err)
				if !ok {
					t.Fatal("reply lost")
				}
				got, err := caller.Outcome(name, id, 1)
				must(t, err)
				if got == nil || got.Content != reply.Content || got.Signer != worker.Signer.Key {
					t.Fatal(got)
				}
				must(t, astral.VerifyReply(astral.Ref{Circle: worker.Circle, Name: name}, *got))
				must(t, caller.Release(name, id))
				// A device operation must be attributed to the remote device.
				id, err = host.AppendRequest(name, astral.Event{Kind: "device"})
				must(t, err)
				claims, err = remote.Claim(name, "member", 10, 1)
				must(t, err)
				if len(claims) != 1 || claims[0].Event.ID != id {
					t.Fatal(claims)
				}
				_, err = remote.Complete(name, id, reply)
				must(t, err)
				got, err = host.Outcome(name, id, 1)
				must(t, err)
				if got == nil {
					t.Fatal("no device outcome")
				}
				must(t, astral.VerifyReply(astral.Ref{Circle: caller.Circle, Name: name}, *got))
				must(t, host.Remove(name))
				awaitPlacement(t, remote, name, 0)
			}
		})
	}
}

func TestAstralOutbox(t *testing.T) {
	lab := startAstralLab(t)
	hostRoot := lab.join(t, "host")
	host, stopHost := rustJournal(t, hostRoot)
	const name = "subject:queues/deferred"
	must(t, host.Declare(name, "shared", []string{"job"}))
	awaitPlacement(t, lab.operator, name, 1)
	publish := workerClient(t, lab.root, lab.operator, name, "publish")
	if _, _, err := lab.operator.Append(name, astral.Event{Kind: "invalid"}); err == nil {
		t.Fatal("parked a semantic refusal")
	}
	stopHost()
	event := astral.Event{ID: "saved", Kind: "job"}
	if _, _, err := publish.Append(name, event); err == nil {
		t.Fatal("parked a signed worker cast")
	}
	if _, err := lab.operator.AppendRequest(name, event); err == nil {
		t.Fatal("parked an awaited request")
	}
	for attempt := range 2 {
		_, fresh, err := lab.operator.Append(name, event)
		must(t, err)
		if fresh != (attempt == 0) {
			t.Fatal("unexpected dedup result", fresh)
		}
	}
	status, err := lab.operator.Status()
	must(t, err)
	if status.Outbox != 1 {
		t.Fatal(status)
	}
	lab.stop()
	wait, _ := nativeNode(t, lab.root, "--listed")
	addr := wait("Listening ")
	status, err = lab.operator.Status()
	must(t, err)
	if status.Outbox != 1 {
		t.Fatal("lost outbox across restart")
	}
	started, _ := nativeNode(t, hostRoot, "--pin", addr)
	started("Authenticated desk ")
	deadline := time.Now().Add(14 * time.Second)
	for {
		status, err = lab.operator.Status()
		must(t, err)
		if status.Outbox == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("outbox did not flush")
		}
		time.Sleep(100 * time.Millisecond)
	}
	items, err := host.Claim(name, "worker", 10, 10)
	must(t, err)
	if len(items) != 1 || items[0].Event.ID != "saved" {
		t.Fatal(items)
	}
}

func TestAstralSpread(t *testing.T) {
	lab := startAstralLab(t)
	bRoot, cRoot := lab.join(t, "bee"), lab.join(t, "cee")
	b, stopB := rustJournal(t, bRoot)
	c, stopC := rustJournal(t, cRoot)
	const name = "subject:queues/shared"
	must(t, b.DeclareSpread(name, nil))
	must(t, c.DeclareSpread(name, nil))
	placed := awaitPlacement(t, lab.operator, name, 2)
	info, err := lab.operator.Status()
	must(t, err)
	astral.RankHosts(astral.Ref{Circle: info.Home, Name: name}, placed)
	preferred, alternate, stop := b, c, stopB
	var status struct{ Local string }
	must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", cRoot)), &status))
	if status.Local == placed[0].Host {
		preferred, alternate, stop = c, b, stopC
	}
	pub := lab.operator
	id, err := pub.AppendRequest(name, astral.Event{ID: "a", Kind: "one"})
	must(t, err)
	info, err = preferred.Status()
	must(t, err)
	if len(info.Hosted) != 1 || info.Hosted[0].Pending != 1 {
		t.Fatalf("rendezvous hash mismatch: %v", info)
	}
	must(t, preferred.Drain(name, true))
	second, err := pub.AppendRequest(name, astral.Event{ID: "b", Kind: "two"})
	must(t, err)
	info, err = alternate.Status()
	must(t, err)
	if info.Hosted[0].Pending != 1 {
		t.Fatal("draining host took work")
	}
	claimed, err := pub.Claim(name, "worker", 10, 2)
	must(t, err)
	if len(claimed) != 2 {
		t.Fatal(claimed)
	}
	for _, item := range claimed {
		ok, err := pub.Complete(name, item.Event.ID, astral.Event{Kind: "result", Content: item.Event.Kind})
		must(t, err)
		if !ok {
			t.Fatal("missed call")
		}
	}
	for _, request := range []string{id, second} {
		got, err := pub.Outcome(name, request, 1)
		must(t, err)
		if got == nil || got.CorrelationID != request {
			t.Fatal(got)
		}
		must(t, pub.Release(name, request))
	}
	must(t, preferred.Drain(name, false))
	// Observe the end of the drain before disconnecting. The next
	// publish must actually try and lose its first choice.
	deadline := time.Now().Add(12 * time.Second)
	for {
		places := awaitPlacement(t, pub, name, 2)
		if !places[0].Draining && !places[1].Draining {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("drain did not clear")
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	_, _, err = pub.Append(name, astral.Event{ID: "fallback", Kind: "job"})
	must(t, err)
	again, err := pub.Claim(name, "after", 1, 1)
	must(t, err)
	if len(again) != 1 || again[0].Event.ID != "fallback" {
		t.Fatal(again)
	}
	must(t, pub.Ack(name, "after", "fallback"))
	must(t, alternate.Declare("subject:queues/conflict", "exclusive", nil))
	must(t, pub.Declare("subject:queues/conflict", "exclusive", nil))
	awaitPlacement(t, pub, "subject:queues/conflict", 1)
	if _, _, err = pub.Append("subject:queues/conflict", astral.Event{Kind: "job"}); err == nil {
		t.Fatal("conflicting hosts accepted")
	}
}

func TestAstralMonitors(t *testing.T) {
	lab := startAstralLab(t)
	leaf := lab.goJournal(t, lab.join(t, "leaf"))
	const entity = "runner"
	const inbox = "subject:runner"
	const cell = "register:runner/state"
	const notices = "subject:parent"
	must(t, lab.operator.Declare(inbox, "exclusive", nil))
	must(t, leaf.Declare(notices, "shared", []string{"system"}))
	awaitPlacement(t, leaf, inbox, 1)
	awaitPlacement(t, lab.operator, notices, 1)
	client := workerClient(t, lab.root, leaf, inbox, "publish,read,claim")
	must(t, client.Set(cell, "alive"))
	r, ok, err := lab.operator.Get(cell)
	must(t, err)
	if !ok || r.Value != "alive" {
		t.Fatal(r)
	}
	must(t, client.Watch(entity, notices))
	for gen := 1; gen <= 2; gen++ {
		must(t, client.Heartbeat(entity, 60))
		must(t, client.Heartbeat(entity, 1))
		status, err := lab.operator.Status()
		must(t, err)
		if len(status.Monitors) != 1 || int(status.Monitors[0].Gen) != gen {
			t.Fatal(status)
		}
		wake, err := leaf.Wait(notices, 6)
		must(t, err)
		if wake != "mail" {
			t.Fatal("missing lapse")
		}
		items, err := leaf.Claim(notices, "parent", 10, 10)
		must(t, err)
		if len(items) != 1 || items[0].Event.Content != "death:runner" || items[0].Event.ID != fmt.Sprintf("death-runner-%d", gen) {
			t.Fatal(items)
		}
		must(t, leaf.Ack(notices, "parent", items[0].Event.ID))
	}
}

func TestAstralWithdrawPlacement(t *testing.T) {
	lab := startAstralLab(t)
	root := lab.join(t, "bee")
	bee, _ := rustJournal(t, root)
	const name = "subject:queues/private"
	must(t, bee.Declare(name, "shared", nil))
	awaitPlacement(t, lab.operator, name, 1)
	did := native(t, true, "device", "--state", root)
	native(t, true, "circle", "renew", "--state", lab.root, "--passphrase-file", lab.pass, did, "--scope", "mesh", "--out", filepath.Join(lab.dir, "restricted"))
	awaitPlacement(t, lab.operator, name, 0)
	if _, _, err := lab.operator.Append(name, astral.Event{Kind: "job"}); err == nil {
		t.Fatal("stale host permission survived renewal")
	}
	state, err := lab.operator.Status()
	must(t, err)
	if state.Outbox != 0 {
		t.Fatal("parked a cast to a withdrawn host")
	}
}

// A real Go host and a real Rust host independently journal work for
// one spread name. The Rust client uses the same API for both.
func TestAstralMixedSpread(t *testing.T) {
	lab := startAstralLab(t)
	goRoot := lab.join(t, "gohost")
	rustRoot := lab.join(t, "rusthost")
	goNode := lab.goJournal(t, goRoot)
	rustNode, _ := rustJournal(t, rustRoot)
	const name = "subject:queues/mixed"
	must(t, goNode.DeclareSpread(name, nil))
	must(t, rustNode.DeclareSpread(name, nil))
	awaitPlacement(t, lab.operator, name, 2)
	if err := lab.operator.SetHost(name, "nobody"); err == nil {
		t.Fatal("unknown host selected")
	}
	for _, label := range []string{"gohost", "rusthost"} {
		must(t, lab.operator.SetHost(name, label))
		awaitPlacement(t, lab.operator, name, 1)
		_, fresh, err := lab.operator.Append(name, astral.Event{Kind: "test", ID: label})
		must(t, err)
		if !fresh {
			t.Fatal("duplicate")
		}
	}
	for _, client := range []*daemon.Client{goNode, rustNode} {
		status, err := client.Status()
		must(t, err)
		if len(status.Hosted) != 1 || status.Hosted[0].Pending != 1 {
			t.Fatalf("wrong host: %v", status)
		}
	}
	must(t, lab.operator.SetHost(name, ""))
	awaitPlacement(t, lab.operator, name, 2)
	jobs, err := lab.operator.Claim(name, "runner", 30, 2)
	must(t, err)
	if len(jobs) != 2 {
		t.Fatal(jobs)
	}
	for _, job := range jobs {
		must(t, lab.operator.Ack(name, "runner", job.Event.ID))
	}
	for _, client := range []*daemon.Client{goNode, rustNode} {
		status, err := client.Status()
		must(t, err)
		if status.Hosted[0].Pending != 0 {
			t.Fatal("missed spread acknowledgment")
		}
	}
}
