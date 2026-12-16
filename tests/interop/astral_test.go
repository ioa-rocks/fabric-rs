package interop

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/astral"
	"ioa.rocks/fabric/astral/daemon"
)

func journalNode(t *testing.T) (string, *daemon.Client, func()) {
	t.Helper()
	dir := t.TempDir()
	root, pass := filepath.Join(dir, "node"), filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("lab"), 0600))
	native(t, true, "circle", "init", "--state", root, "--name", "lab", "--device", "desk", "--passphrase-file", pass, "--listen", loopback)
	wait, stop := nativeNode(t, root)
	wait("Listening ")
	return root, daemon.NewClient(filepath.Join(root, "store", "astral")), stop
}

func TestAstralCalls(t *testing.T) {
	root, c, stop := journalNode(t)
	const name = "subject:queues/jobs"
	must(t, c.Declare(name, astral.DeliveryExclusive, []string{"request"}))
	worker := func(label, verbs string) (*daemon.Client, *astral.Signer) {
		file := filepath.Join(t.TempDir(), label+".key")
		native(t, true, "circle", "grant", "new", "--state", root, "--device", "--out", file, "--verbs", verbs, "--res", name)
		s, err := astral.LoadKeyFile(file)
		must(t, err)
		return c.WithKey(s), s
	}
	caller, pub := worker("pub", "publish")
	other, _ := worker("other", "publish")
	w, sub := worker("worker", "claim")
	if _, _, err := w.Append(name, astral.Event{Kind: "request"}); err == nil {
		t.Fatal("claim key published")
	}
	ev := astral.Event{Kind: "request", ID: "first", Content: "data\x00tail", Source: "go@fake", ReplyTarget: "subject:return"}
	id, err := caller.AppendRequest(name, ev)
	must(t, err)
	if id != ev.ID {
		t.Fatal(id)
	}
	if _, fresh, err := caller.Append(name, ev); err != nil || fresh {
		t.Fatalf("dedup: %v %v", fresh, err)
	}
	claim, err := w.Claim(name, "test", 30, 1)
	must(t, err)
	if len(claim) != 1 || !claim[0].Awaited || claim[0].Event.Content != ev.Content || !strings.HasSuffix(claim[0].Event.Source, "@desk") || strings.Contains(claim[0].Event.Source, "fake") {
		t.Fatal(claim)
	}
	if _, err := c.Claim(name, "test", 30, 1); err == nil {
		t.Fatal("borrowed a different principal's lease")
	}
	if _, err := c.Complete(name, id, astral.Event{Kind: "result"}); err == nil {
		t.Fatal("completed as a different principal")
	}
	if _, err := other.Outcome(name, id, 0); err == nil {
		t.Fatal("other publisher collected reply")
	}
	if err := other.Release(name, id); err == nil {
		t.Fatal("other publisher released call")
	}
	stop()
	wait, _ := nativeNode(t, root)
	wait("Listening ")
	reply := astral.Event{Kind: "result", Content: "ready\x00now"}
	bad := reply
	bad.CorrelationID = id
	astral.SignReply(sub.Priv, sub.Key, astral.Ref{Circle: pub.Circle, Name: name}, &bad)
	bad.Content = "tampered"
	if _, err := w.Complete(name, id, bad); err == nil {
		t.Fatal("forged reply accepted")
	}
	done, err := w.Complete(name, id, reply)
	must(t, err)
	if !done {
		t.Fatal("lost call on restart")
	}
	got, err := caller.Outcome(name, id, 1)
	must(t, err)
	if got == nil || got.Content != reply.Content || got.Signer != sub.Key {
		t.Fatal(got)
	}
	must(t, astral.VerifyReply(astral.Ref{Circle: pub.Circle, Name: name}, *got))
	must(t, caller.Release(name, id))
	if _, err := caller.Outcome(name, id, 0); err == nil {
		t.Fatal("released reply survived")
	}
	id, err = caller.AppendRequest(name, astral.Event{Kind: "request"})
	must(t, err)
	claim, err = w.Claim(name, "test", 30, 1)
	must(t, err)
	if len(claim) != 1 || claim[0].Event.ID != id {
		t.Fatal(claim)
	}
	must(t, w.Ack(name, "test", id))
	if _, err := caller.Outcome(name, id, 0); err == nil || !strings.Contains(err.Error(), "without a reply") {
		t.Fatal(err)
	}

	// Recheck authority when collecting even if the reply was valid at commit.
	unread, err := caller.AppendRequest(name, astral.Event{Kind: "request"})
	must(t, err)
	_, err = w.Claim(name, "test", 30, 1)
	must(t, err)
	_, err = w.Complete(name, unread, reply)
	must(t, err)

	// A new grant must not be necessary to reclaim a revoked worker's hold.
	id, err = caller.AppendRequest(name, astral.Event{Kind: "request"})
	must(t, err)
	_, err = w.Claim(name, "test", 30, 1)
	must(t, err)
	st, err := c.Status()
	must(t, err)
	if len(st.Hosted) != 1 || st.Hosted[0].Pending != 1 || len(st.Claims) != 1 || st.Claims[0].Hold.Principal != sub.Key {
		t.Fatal(st)
	}
	native(t, true, "circle", "grant", "revoke", "--state", root, fmt.Sprintf("%x", sub.Auth[:8]))
	until := time.Now().Add(4 * time.Second)
	for {
		claim, err = c.Claim(name, "replacement", 30, 1)
		if err == nil && len(claim) == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("revoked lease blocked delivery: %v %v", claim, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err = w.Claim(name, "test", 30, 1); err == nil {
		t.Fatal("revoked claim accepted")
	}
	if _, err := caller.Outcome(name, unread, 0); err == nil || !strings.Contains(err.Error(), "unverified reply") {
		t.Fatalf("uncollected reply after revocation: %v", err)
	}
	_, err = c.Complete(name, id, reply)
	must(t, err)
	got, err = caller.Outcome(name, id, 1)
	must(t, err)
	if got == nil {
		t.Fatal("missing device reply")
	}
	must(t, astral.VerifyReply(astral.Ref{Circle: pub.Circle, Name: name}, *got))
}

func TestAstralDelivery(t *testing.T) {
	_, c, _ := journalNode(t)
	const name = "subject:queues/shared"
	if err := c.Declare("subject:queues/_reply/old", "", nil); err == nil {
		t.Fatal("retired queue")
	}
	must(t, c.DeclareExpiring(name, "shared", []string{"job"}, 0, 2))
	if _, _, err := c.Append(name, astral.Event{Kind: "bad"}); err == nil {
		t.Fatal("wrong kind accepted")
	}
	for _, id := range []string{"a", "b"} {
		_, fresh, err := c.Append(name, astral.Event{Kind: "job", ID: id})
		must(t, err)
		if !fresh {
			t.Fatal("lost event")
		}
	}
	if _, _, err := c.Append(name, astral.Event{Kind: "job", ID: "c"}); err == nil {
		t.Fatal("queue cap was ignored")
	}
	type delivery struct {
		items []astral.Claimed
		err   error
	}
	replies := make(chan delivery, 2)
	for _, consumer := range []string{"one", "two"} {
		go func(label string) {
			claim, err := c.Claim(name, label, 1, 1)
			replies <- delivery{claim, err}
		}(consumer)
	}
	seen := map[string]bool{}
	for range 2 {
		d := <-replies
		must(t, d.err)
		if len(d.items) != 1 {
			t.Fatal(d.items)
		}
		seen[d.items[0].Event.ID] = true
	}
	if len(seen) != 2 {
		t.Fatal("overlapping claims")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, err := c.Complete(name, "a", astral.Event{Kind: "late"}); err == nil {
		t.Fatal("completed under expired lease")
	}
	again, err := c.Claim(name, "three", 20, 2)
	must(t, err)
	if len(again) != 2 || again[0].Event.ID != "a" || again[1].Event.ID != "b" {
		t.Fatal(again)
	}
	for _, m := range again {
		must(t, c.Ack(name, "three", m.Event.ID))
	}
	if _, _, err := c.Append(name, astral.Event{Kind: "job", ID: "c"}); err == nil {
		t.Fatal("cap lost after ack")
	}
	must(t, c.DeclareSpread(name, nil))
	must(t, c.Drain(name, true))
	must(t, c.Declare(name, "shared", nil))
	if _, _, err := c.Append(name, astral.Event{Kind: "job", ID: "c"}); err == nil {
		t.Fatal("redeclare ended drain")
	}
	must(t, c.Drain(name, false))
	_, _, err = c.Append(name, astral.Event{Kind: "job", ID: "c"})
	must(t, err)
	must(t, c.Remove(name))
	must(t, c.DeclareExpiring(name, "exclusive", nil, time.Second, 0))
	time.Sleep(2200 * time.Millisecond)
	if _, _, err = c.Append(name, astral.Event{Kind: "job"}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatal(err)
	}
	must(t, c.Declare(name, "shared", nil))
	if _, fresh, err := c.Append(name, astral.Event{Kind: "job", ID: "a"}); err != nil || !fresh {
		t.Fatalf("old id after expiry: %v %v", fresh, err)
	}
	const cell = "register:jobs/state"
	must(t, c.Set(cell, "ready"))
	if reg, ok, err := c.Get(cell); err != nil || !ok || reg.Value != "ready" {
		t.Fatalf("%+v %v %v", reg, ok, err)
	}
}

func TestAstralQuota(t *testing.T) {
	_, c, _ := journalNode(t)
	const jobs = "subject:queues/jobs"
	const other = "subject:queues/other"
	must(t, c.Declare(jobs, "shared", nil))
	must(t, c.Declare(other, "shared", nil))
	for i := range 100 {
		_, err := c.AppendRequest(jobs, astral.Event{Kind: "job", ID: fmt.Sprint(i)})
		must(t, err)
	}
	ev := astral.Event{Kind: "job", ID: "overflow"}
	if _, err := c.AppendRequest(other, ev); err == nil {
		t.Fatal("ignored per-caller quota")
	}
	if items, err := c.Claim(other, "test", 1, 1); err != nil || len(items) != 0 {
		t.Fatalf("partial append %v %v", items, err)
	}
	must(t, c.Release(jobs, "0"))
	must(t, c.Release(jobs, "0"))
	_, err := c.AppendRequest(other, ev)
	must(t, err)
	items, err := c.Claim(jobs, "worker", 1, 1)
	must(t, err)
	if len(items) != 1 || items[0].Awaited || items[0].Event.ID != "0" {
		t.Fatal("releasing a reply cancelled work")
	}
}
