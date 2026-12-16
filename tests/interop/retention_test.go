package interop

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/statement"
)

// Seed the native roster with real Go signatures on either side of the
// retention boundary. Leave the input file stale through a daemon restart.
func TestNativeRetention(t *testing.T) {
	lab := newVault(t)
	held, err := circle.Open(filepath.Join(lab.root, "node", "circles", "lab"))
	must(t, err)
	key, err := held.Unlock("dispose")
	must(t, err)
	path := filepath.Join(lab.root, "node", "roster.cbor")
	data, err := os.ReadFile(path)
	must(t, err)
	var roster struct {
		DID        string   `cbor:"did"`
		Admissions [][]byte `cbor:"a"`
		Cuts       [][]byte `cbor:"r"`
	}
	must(t, cbor.Unmarshal(data, &roster))
	now := time.Now()
	issue := func(name string, age time.Duration) *cert.Cert {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		c, err := cert.Issue(key, pub, cert.CmdMember, cert.Meta{Name: name}, now.Add(-age), time.Hour)
		must(t, err)
		raw, err := c.Marshal()
		must(t, err)
		roster.Admissions = append(roster.Admissions, raw)
		return c
	}
	recent := issue("lapsed", 24*time.Hour)
	old := issue("gone", circle.LapsedRetention+48*time.Hour)
	target := old.Stmt.ID()
	cut, err := circle.RevokeAs(key, nil, roster.DID, statement.Target{ID: target[:]}, now)
	must(t, err)
	removal, err := circle.Revoke(key, old.Payload.Aud, now)
	must(t, err)
	for _, r := range []*circle.Revocation{cut, removal} {
		raw, err := r.Marshal()
		must(t, err)
		roster.Cuts = append(roster.Cuts, raw)
	}
	data, err = cbor.Marshal(roster)
	must(t, err)
	must(t, os.WriteFile(path, data, 0600))
	fixture := meshFixture{storeDir: filepath.Join(lab.root, "store")}
	for range 2 {
		stop := lab.start(t)
		r := fixture.savedRoster(t)
		if len(r.Admissions) != 2 || len(r.Cuts) != 1 {
			t.Fatalf("saved %d admissions and %d cuts", len(r.Admissions), len(r.Cuts))
		}
		stop()
	}
	if out := lab.manage(t, true, "list", "--lapsed"); !strings.Contains(out, recent.Payload.Aud) || strings.Contains(out, old.Payload.Aud) {
		t.Fatal(out)
	}
	dir := t.TempDir()
	lab.manage(t, true, "renew", recent.Payload.Aud, "--out", filepath.Join(dir, "renewal"))
	lab.manage(t, false, "restore", old.Payload.Aud, "--out", filepath.Join(dir, "missing"))
	admit := []string{"admit", old.Payload.Aud, "--name", "gone", "--out", filepath.Join(dir, "return")}
	lab.manage(t, false, admit...)
	lab.manage(t, true, append(admit, "--restore")...)
	if out := lab.manage(t, true, "list"); !strings.Contains(out, recent.Payload.Aud) || !strings.Contains(out, old.Payload.Aud) {
		t.Fatal(out)
	}
}
