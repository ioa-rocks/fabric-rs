package interop

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/admission"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
)

func TestDeviceTargets(t *testing.T) {
	lab := newVault(t)
	dir := t.TempDir()
	device := native(t, true, "device", "--state", filepath.Join(dir, "leaf"))
	pub, err := did.KeyFor(device)
	must(t, err)
	fp := admission.Fingerprint(pub)
	lab.manage(t, true, "admit", device, "--name", "leaf", "--out", filepath.Join(dir, "bundle"))
	roster := lab.manage(t, true, "list")
	var peer string
	for _, line := range strings.Split(roster, "\n") {
		if strings.HasPrefix(line, "leaf "+device+" ") && strings.Contains(line, "fingerprint="+fp) {
			peer = strings.Fields(line)[2]
		}
	}
	if peer == "" {
		t.Fatal(roster)
	}
	lab.manage(t, true, "renew", "leaf", "--out", filepath.Join(dir, "renew"))
	lab.manage(t, true, "revoke", fp[:10])
	if strings.Contains(lab.manage(t, true, "list"), device) {
		t.Fatal("fingerprint selected wrong device")
	}
	lab.manage(t, true, "restore", peer[:20], "--out", filepath.Join(dir, "restore"))
	if !strings.Contains(lab.manage(t, true, "list"), device) {
		t.Fatal("failed to restore removed device")
	}

	// Another owner can have issued a conflicting name offline.
	owner, err := circle.Open(filepath.Join(lab.root, "node", "circles", "lab"))
	must(t, err)
	key, err := owner.Unlock("dispose")
	must(t, err)
	second, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	dup, err := cert.Issue(key, second, cert.CmdMember, cert.Meta{Name: "leaf"}, time.Now().Add(-time.Minute), time.Hour)
	must(t, err)
	raw, err := dup.Marshal()
	must(t, err)
	path := filepath.Join(lab.root, "node", "roster.cbor")
	data, err := os.ReadFile(path)
	must(t, err)
	var set struct {
		DID        string   `cbor:"did"`
		Admissions [][]byte `cbor:"a"`
		Cuts       [][]byte `cbor:"r"`
	}
	must(t, cbor.Unmarshal(data, &set))
	set.Admissions = append(set.Admissions, raw)
	before, err := cbor.Marshal(set)
	must(t, err)
	must(t, os.WriteFile(path, before, 0600))
	for _, target := range []string{"leaf", "desk", fp[:7], "12D3KooW", "unknown"} {
		out := lab.manage(t, false, "revoke", target)
		if target == "leaf" && !strings.Contains(out, "ambiguous") {
			t.Fatal(out)
		}
	}
	after, err := os.ReadFile(path)
	must(t, err)
	if !bytes.Equal(before, after) {
		t.Fatal("rejected selection changed roster")
	}
	lab.manage(t, true, "revoke", peer)
	if got := lab.manage(t, true, "list"); strings.Contains(got, device) || !strings.Contains(got, did.ForKey(second)) {
		t.Fatal(got)
	}
}
