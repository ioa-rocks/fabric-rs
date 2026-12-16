package interop

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/statement"
)

func TestSharedGrant(t *testing.T) {
	lab := newVault(t)
	dir := t.TempDir()
	team := func(ok bool, args ...string) string {
		t.Helper()
		return lab.manage(t, ok, append([]string{"--in-circle", "team"}, args...)...)
	}
	team(true, "init", "--name", "guest", "--device", "desk", "--listen", loopback)
	held := strings.Fields(lab.manage(t, true, "held"))
	owner, guest := held[1], held[4]
	grant := func(ok bool, args ...string) string {
		t.Helper()
		return lab.manage(t, ok, append([]string{"grant"}, args...)...)
	}
	const jobs = "subject:jobs/one"
	file := filepath.Join(dir, "public")
	share := func(ok bool, to, res, verbs, out string) string {
		t.Helper()
		return grant(ok, "share", "--to", to, "--res", res, "--verbs", verbs, "--out", out)
	}
	verify := func(ok bool, raw, res, verb string) {
		t.Helper()
		grant(ok, "verify", raw, "--res", res, "--verb", verb)
	}
	share(false, owner, jobs, "claim", file)
	share(false, guest, jobs, "member", file)
	share(false, guest, "bucket:photos", "claim", file)
	share(false, guest, "subject:*/one", "claim", file)
	id := strings.Fields(share(true, guest, "subject:jobs/*", "claim,ack", file))[0]
	share(false, guest, jobs, "publish", file)
	verify(true, file, jobs, "claim")
	verify(false, file, jobs, "publish")
	verify(false, file, "subject:jobs/*", "claim")
	verify(false, file, "subject:outside", "claim")
	team(false, "grant", "verify", file, "--res", jobs, "--verb", "claim")

	read := func(path string) *statement.Statement {
		t.Helper()
		raw, err := os.ReadFile(path)
		must(t, err)
		st, err := statement.Decode(raw)
		must(t, err)
		return st
	}
	st := read(file)
	identity := read(filepath.Join(lab.root, "circles", "team", "node", "cert.cbor"))
	device := identity.Payload.Aud
	if st.IDHex() != id || st.Payload.Aud != guest || st.Payload.Del != 0 {
		t.Fatal("incorrect grant identity or depth")
	}
	roots := statement.RootMap{
		owner: statement.NewDIDRoot(owner).RootKeys(owner),
		guest: statement.NewDIDRoot(guest).RootKeys(guest),
	}
	want := statement.Want{Sub: owner, Res: statement.Resource{Kind: "subject", Name: jobs}, Verb: "claim", PresentingKey: device, Now: time.Now()}
	_, err := statement.Verify(st, identity, roots, nil, want)
	must(t, err)
	if _, err := statement.Verify(st, nil, roots, nil, want); err == nil {
		t.Fatal("Go accepted missing identity")
	}
	bucket := filepath.Join(dir, "bucket")
	share(true, guest, "bucket:photos", "write", bucket)
	verify(true, bucket, "bucket:photos", "sync")
	verify(false, bucket, "bucket:photos", "blob")
	verify(false, bucket, "bucket:private", "sync")
	// A supplied copy must never bypass a held circle's local policy.
	saved := filepath.Join(dir, "saved-identity")
	raw, err := identity.Bytes()
	must(t, err)
	must(t, os.WriteFile(saved, raw, 0600))
	rejectCopy := func() {
		t.Helper()
		grant(false, "verify", file, "--identity", saved, "--res", jobs, "--verb", "claim")
	}
	team(true, "retire")
	rejectCopy()
	verify(false, file, jobs, "claim")
	team(true, "resume")
	team(true, "renew", device, "--scope", "vault", "--out", filepath.Join(dir, "vault"))
	verify(false, file, jobs, "claim")
	verify(true, bucket, "bucket:photos", "sync")
	team(true, "renew", device, "--scope", "full", "--out", filepath.Join(dir, "full"))
	verify(true, file, jobs, "claim")
	team(true, "revoke", device)
	rejectCopy()
	verify(false, file, jobs, "claim")
	team(true, "restore", device, "--out", filepath.Join(dir, "restored"))
	verify(true, file, jobs, "claim")
	lab.manage(t, true, "rotate")
	team(true, "rotate")
	verify(true, file, jobs, "claim")
	grant(true, "revoke", id[:12])
	verify(false, file, jobs, "claim")
	verify(true, bucket, "bucket:photos", "sync")
	if !strings.Contains(grant(true, "list"), id+" revoked") {
		t.Fatal("grant still active in inventory")
	}
	successor := filepath.Join(dir, "successor")
	share(true, guest, jobs, "publish", successor)
	verify(true, successor, jobs, "publish")
	lab.manage(t, true, "rotate", "--compromised")
	verify(false, successor, jobs, "publish")
}

func TestSharedGrantGoInput(t *testing.T) {
	lab := newVault(t)
	lab.manage(t, true, "--in-circle", "team", "init", "--name", "guest", "--device", "desk", "--listen", loopback)
	held := strings.Fields(lab.manage(t, true, "held"))
	owner, guest := held[1], held[4]
	issuer, err := circle.Open(filepath.Join(lab.root, "node", "circles", "lab"))
	must(t, err)
	key, err := issuer.Unlock("dispose")
	must(t, err)
	const resource = "subject:metrics"
	file := filepath.Join(t.TempDir(), "go")
	test := func(ok bool, audience, domain string, issued time.Time, tamper bool) {
		t.Helper()
		grant, err := statement.Sign(key, statement.Payload{
			Sub: owner, Aud: audience, Res: []statement.Resource{{Sub: domain, Kind: "subject", Name: resource}},
			Verbs: []string{"read"}, Iat: issued.Unix(), Nbf: issued.Unix(), Exp: issued.Add(time.Hour).Unix(),
		}, nil)
		must(t, err)
		raw, err := grant.Bytes()
		must(t, err)
		if tamper {
			raw[len(raw)-1] ^= 1
		}
		must(t, os.WriteFile(file, raw, 0600))
		native(t, ok, "circle", "--state", lab.root, "grant", "verify", file, "--res", resource, "--verb", "read")
	}
	now := time.Now()
	test(true, guest, "", now, false)
	test(false, guest, guest, now, false)
	test(false, guest, owner, now, true)
	test(false, guest, owner, now.Add(-2*time.Hour), false)
	test(false, guest, owner, now.Add(time.Hour), false)
	foreign := strings.Fields(newVault(t).manage(t, true, "held"))[1]
	test(false, foreign, owner, now, false)
}

// The second node has neither owner key. Its home admission is mesh-only,
// so its own circle cannot supply the requested verb through that path.
func TestSharedGrantSync(t *testing.T) {
	a := newVault(t)
	dir := t.TempDir()
	a.manage(t, true, "--in-circle", "team", "init", "--name", "guest", "--device", "guest-admin", "--listen", loopback)
	wait, _ := nativeNode(t, a.root)
	wait("Listening ")
	wait("Listening ")
	leaf := filepath.Join(dir, "leaf")
	device := native(t, true, "device", "--state", leaf)
	join := func(label, name, scope string) string {
		t.Helper()
		state := circleStatus(t, a.root, label)
		pin := state.Listening[0] + "/p2p/" + state.Local
		bundle := filepath.Join(dir, name+".bundle")
		issue := []string{"admit", device, "--name", name, "--scope", scope, "--gate", pin, "--out", bundle}
		accept := []string{"join", "--state", leaf, bundle, "--listen", loopback}
		if label != "" {
			issue = append(issue, "--in-circle", label)
			accept = append(accept, "--in-circle", "local-team")
		}
		a.manage(t, true, issue...)
		wait("Member " + name + " ")
		native(t, true, accept...)
		return state.Circle
	}
	join("", "mesh-leaf", "mesh")
	guest := join("team", "claimant", "astral")
	online, stop := nativeNode(t, leaf)
	online("Authenticated ")
	online("Authenticated ")
	file := filepath.Join(dir, "grant")
	const res = "subject:jobs"
	id := strings.Fields(a.manage(t, true, "grant", "share", "--to", guest, "--res", res, "--verbs", "claim", "--out", file))[0]
	args := []string{"circle", "--state", leaf, "grant", "verify", file, "--res", res, "--verb", "claim"}
	native(t, true, args...)
	a.manage(t, true, "grant", "revoke", id)
	eventually(t, func() bool {
		out, err := exec.CommandContext(t.Context(), os.Getenv("FABRIC_RS"), args...).CombinedOutput()
		return err != nil && strings.Contains(string(out), "authority revoked")
	})
	stop()
	if out := native(t, false, args...); !strings.Contains(out, "authority revoked") {
		t.Fatalf("lost revocation on shutdown: %s", out)
	}
	for _, label := range []string{"", "local-team"} {
		list := []string{"circle", "--state", leaf, "list"}
		if label != "" {
			list = append(list, "--in-circle", label)
		}
		if out := native(t, true, list...); !strings.Contains(out, "owner=false") || !strings.Contains(out, device) {
			t.Fatal(out)
		}
	}
}
