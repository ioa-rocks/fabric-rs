package interop

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/astral"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
)

func TestWorkerGrants(t *testing.T) {
	dir := t.TempDir()
	root := filepath.Join(dir, "issuer")
	pass := filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("example"), 0600))
	native(t, true, "circle", "init", "--name", "lab", "--device", "owner", "--state", root, "--passphrase-file", pass, "--listen", loopback)
	grant := func(ok bool, args ...string) string {
		t.Helper()
		return native(t, ok, append([]string{"circle", "grant", "--state", root}, args...)...)
	}
	const subject = "subject:queues/jobs"
	for _, kind := range []string{"device", "owner"} {
		file := filepath.Join(dir, kind+".key")
		args := []string{"new", "--out", file, "--label", kind, "--res", "subject:queues/*", "--verbs", "claim,ack"}
		if kind == "device" {
			args = append(args, "--device")
		} else {
			args = append(args, "--passphrase-file", pass)
		}
		id := strings.Fields(grant(true, args...))[0]
		stat, err := os.Stat(file)
		must(t, err)
		if stat.Mode().Perm() != 0600 {
			t.Fatal(stat.Mode())
		}
		signer, err := astral.LoadKeyFile(file)
		must(t, err)
		st, err := statement.Decode(signer.Chain)
		must(t, err)
		if (st.Parent() != nil) != (kind == "device") || st.IDHex() != id || signer.Auth != st.ID() {
			t.Fatal("wrong key ancestry")
		}
		roots := statement.NewDIDRoot(signer.Circle)
		proof, err := statement.Compile(st, nil, signer.Circle, roots)
		must(t, err)
		now := time.Now()
		want := statement.Want{Sub: signer.Circle, Res: statement.Resource{Kind: "subject", Name: subject}, Verb: "claim", PresentingKey: signer.Key, Now: now}
		must(t, proof.Check(roots, nil, want))
		ref := astral.Ref{Circle: signer.Circle, Name: subject}
		envelope := signer.Sign("claim", ref, "", "worker", "", now)
		must(t, envelope.Verify("claim", ref, "", "worker", "", now))
		grant(true, "check", file, "--subject", subject, "--verb", "claim")
		grant(false, "check", file, "--subject", subject, "--verb", "publish")
		grant(false, "check", file, "--subject", "subject:outside", "--verb", "claim")
		grant(false, "check", file, "--subject", "*", "--verb", "claim")
		if kind == "device" {
			// A renewal changes the current entry. The worker needs a cut
			// descending from its original proof, even after that renewal.
			native(t, true, "circle", "renew", "--state", root, "--passphrase-file", pass, st.Parent().Payload.Aud, "--out", filepath.Join(dir, "renewal"))
			grant(true, "check", file, "--subject", subject, "--verb", "claim")
		}
		grant(true, "revoke", id[:10], "--passphrase-file", pass)
		grant(false, "check", file, "--subject", subject, "--verb", "claim")
		if !strings.Contains(grant(true, "list"), id+" revoked") {
			t.Fatal("missing revocation")
		}
		raw, err := os.ReadFile(filepath.Join(root, "node", "roster.cbor"))
		must(t, err)
		var set struct {
			Cuts [][]byte `cbor:"r"`
		}
		must(t, cbor.Unmarshal(raw, &set))
		revs := statement.NewRevocationSet()
		for _, raw := range set.Cuts {
			cut, err := statement.Decode(raw)
			must(t, err)
			_, err = revs.Add(cut)
			must(t, err)
		}
		if proof.Check(roots, revs, want) == nil {
			t.Fatal("Go ignored Rust grant revocation")
		}
	}

	// Rust reads a Go key file and uses the signed subject and verbs even
	// when the descriptive JSON claims broader access.
	held, err := circle.Open(filepath.Join(root, "node", "circles", "lab"))
	must(t, err)
	priv, err := held.Unlock("example")
	must(t, err)
	pub, worker, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	now := time.Now().Unix()
	s, err := statement.Sign(priv, statement.Payload{
		Sub: held.Config.DID, Aud: did.ForKey(pub), Res: []statement.Resource{{Kind: "subject", Name: subject}},
		Verbs: []string{"read"}, Iat: now, Nbf: now, Exp: now + 3600,
	}, nil)
	must(t, err)
	raw, err := s.Bytes()
	must(t, err)
	file := filepath.Join(dir, "go.key")
	k := astral.KeyFile{ID: s.IDHex(), DID: did.ForKey(pub), Circle: held.Config.DID,
		Res: []string{"*"}, Verbs: []string{"read", "claim"}, Exp: now + 7200,
		Seed: base64.StdEncoding.EncodeToString(worker.Seed()), Chain: base64.StdEncoding.EncodeToString(raw)}
	must(t, astral.WriteKeyFile(file, k))
	grant(true, "check", file, "--subject", subject, "--verb", "read")
	grant(false, "check", file, "--subject", subject, "--verb", "claim")
	grant(false, "check", file, "--subject", "subject:other", "--verb", "read")
	k.Seed = base64.StdEncoding.EncodeToString(make([]byte, 32))
	must(t, astral.WriteKeyFile(file, k))
	grant(false, "check", file, "--subject", subject, "--verb", "read")
}

func TestRenewScope(t *testing.T) {
	dir := t.TempDir()
	root, pass := filepath.Join(dir, "issuer"), filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("example"), 0600))
	manage := func(args ...string) string {
		t.Helper()
		return native(t, true, append([]string{"circle", "--state", root, "--passphrase-file", pass}, args...)...)
	}
	manage("init", "--name", "lab", "--device", "owner", "--listen", loopback)
	device := native(t, true, "device", "--state", root)
	file := filepath.Join(dir, "worker.key")
	const subject = "subject:queues/jobs"
	manage("grant", "new", "--device", "--out", file, "--res", subject)
	check := func(ok bool) {
		t.Helper()
		native(t, ok, "circle", "grant", "--state", root, "check", file, "--subject", subject, "--verb", "claim")
	}
	check(true)
	renew := func(scope, ip string) *cert.Cert {
		t.Helper()
		path := filepath.Join(dir, scope)
		args := []string{"renew", device, "--scope", scope, "--out", path}
		if ip != "" {
			args = append(args, "--ip", ip)
		}
		manage(args...)
		bundle, err := circle.ReadBundle(path)
		must(t, err)
		adm, err := bundle.DeviceAdmission()
		must(t, err)
		c, err := cert.FromStatement(adm.Stmt)
		must(t, err)
		return c
	}
	mesh := renew("mesh", "")
	if mesh.Payload.Meta.IP != "" || mesh.Allows(cert.ScopeTun) || mesh.Allows(cert.ScopeVault) || mesh.Allows(cert.ScopeAstral) {
		t.Fatal("mesh-only renewal retained application rights")
	}
	check(false)
	native(t, false, "circle", "grant", "--state", root, "new", "--device", "--out", file+".next", "--res", subject)
	vault := renew("vault,tun", "100.64.0.30")
	if vault.Payload.Meta.IP != "100.64.0.30/24" || !vault.Allows(cert.ScopeTun) || !vault.Allows(cert.ScopeVault) || vault.Allows(cert.ScopeAstral) {
		t.Fatal("wrong scope after address change")
	}
	other := native(t, true, "device", "--state", filepath.Join(dir, "other"))
	manage("admit", other, "--name", "other", "--scope", "mesh", "--out", filepath.Join(dir, "bundle"))
	manage("revoke", other)
	if out := manage("expiring", "--days", "1"); out != "" {
		t.Fatal(out)
	}
	if out := manage("expiring", "--days", "400", "--renew"); !strings.Contains(out, "Renewed 1 admissions") || strings.Contains(out, other) {
		t.Fatal(out)
	}
	check(false)
}
