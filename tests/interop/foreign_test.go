package interop

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
)

// A device can hold delegated proof bytes without joining the issuing
// circle or keeping any of its roster, network configuration or secrets.
func TestForeignIdentity(t *testing.T) {
	lab := newVault(t)
	dir := t.TempDir()
	held := lab.manage(t, true, "held")
	owner := strings.Fields(held)[1]
	device := native(t, true, "device", "--state", lab.root)
	pub, root, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	foreign := did.ForKey(pub)
	intermediate, delegate, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	grant, proof := filepath.Join(dir, "grant"), filepath.Join(dir, "identity")
	const jobs = "subject:jobs"
	lab.manage(t, true, "grant", "share", "--to", foreign, "--res", jobs, "--verbs", "read,publish", "--out", grant)
	raw, err := os.ReadFile(grant)
	must(t, err)
	st, err := statement.Decode(raw)
	must(t, err)
	now := time.Now()
	sign := func(key ed25519.PrivateKey, to, domain, verb string, start time.Time, depth int, parent *statement.Statement) *statement.Statement {
		t.Helper()
		link, err := statement.Sign(key, statement.Payload{
			Sub: foreign, Aud: to, Del: depth,
			Res:   []statement.Resource{{Sub: domain, Kind: "subject", Name: jobs}},
			Verbs: []string{verb}, Iat: start.Unix(), Nbf: start.Unix(), Exp: start.Add(time.Hour).Unix(),
		}, parent)
		must(t, err)
		return link
	}
	run := func(ok bool, verb string) string {
		t.Helper()
		return lab.manage(t, ok, "grant", "verify", grant, "--identity", proof, "--res", jobs, "--verb", verb)
	}
	roots := statement.RootMap{owner: statement.NewDIDRoot(owner).RootKeys(owner)}
	check := func(ok bool, identity *statement.Statement) {
		t.Helper()
		want := statement.Want{Sub: owner, Res: statement.Resource{Kind: "subject", Name: jobs}, Verb: "read", PresentingKey: device, Now: time.Now()}
		if _, err := statement.Verify(st, identity, roots, nil, want); (err == nil) != ok {
			t.Fatalf("Go verification: %v", err)
		}
		data, err := identity.Bytes()
		must(t, err)
		must(t, os.WriteFile(proof, data, 0600))
		if out := run(ok, "read"); ok && !strings.Contains(out, "Foreign revocations") {
			t.Fatal(out)
		}
	}
	check(true, sign(root, device, owner, "read", now, 0, nil))
	run(false, "publish")
	check(false, sign(delegate, device, owner, "read", now, 0, nil))
	check(false, sign(root, device, foreign, "read", now, 0, nil))
	check(false, sign(root, device, owner, "read", now.Add(-2*time.Hour), 0, nil))
	check(false, sign(root, did.ForKey(intermediate), owner, "read", now, 0, nil))
	parent := sign(root, did.ForKey(intermediate), owner, "read", now, 1, nil)
	check(true, sign(delegate, device, owner, "read", now, 0, parent))
	data, err := os.ReadFile(proof)
	must(t, err)
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 1
	must(t, os.WriteFile(proof, bad, 0600))
	run(false, "read")
	must(t, os.WriteFile(proof, data, 0600))
	lab.manage(t, true, "grant", "revoke", st.IDHex())
	run(false, "read")
	if held != lab.manage(t, true, "held") {
		t.Fatal("verification imported a foreign root")
	}
}
