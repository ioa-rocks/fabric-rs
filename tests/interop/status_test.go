package interop

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/peer"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
)

func TestStatusDiagnostics(t *testing.T) {
	lab := newVault(t)
	// Seed independently signed conflicting allocations, which the
	// local allocator would refuse to issue.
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
	}
	must(t, cbor.Unmarshal(data, &roster))
	for _, name := range []string{"one", "two", "expired"} {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		at := time.Now().Add(-time.Minute)
		if name == "expired" {
			at = at.Add(-24 * time.Hour)
		}
		c, err := cert.Issue(key, pub, cert.CmdMember, cert.Meta{Name: name, IP: "100.64.0.7/24"}, at, time.Hour)
		must(t, err)
		raw, err := c.Marshal()
		must(t, err)
		roster.Admissions = append(roster.Admissions, raw)
	}
	data, err = cbor.Marshal(roster)
	must(t, err)
	must(t, os.WriteFile(path, data, 0600))
	lab.manage(t, true, "init", "--name", "backup", "--in-circle", "aux", "--device", "desk", "--listen", loopback)
	lab.manage(t, true, "retire", "--in-circle", "aux")
	type report struct {
		State, Agent string
		DNS, Overlay bool
		Refused      int `json:"refused_inbound"`
		Lapsed       []struct{ Name string }
		Members      []struct {
			Name     string
			Verbs    []string
			Conflict bool `json:"ip_conflict"`
			Due      bool `json:"expires_soon"`
		}
	}
	status := func() report {
		var all map[string]report
		must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root, "--all")), &all))
		if len(all) != 2 || all["aux"].State != "retired" {
			t.Fatal(all)
		}
		return all["home"]
	}
	if status().State != "unavailable" {
		t.Fatal("inactive node reported as running")
	}
	wait, _ := nativeNode(t, lab.root)
	addr, err := peer.AddrInfoFromString(wait("Listening "))
	must(t, err)
	stranger := node(t)
	_ = stranger.Connect(t.Context(), *addr)
	eventually(t, func() bool { return status().Refused > 0 })
	got := status()
	if got.State != "running" || got.DNS || got.Overlay || !strings.HasPrefix(got.Agent, "fabric-rs/") || len(got.Lapsed) != 1 || got.Lapsed[0].Name != "expired" || len(got.Members) != 3 {
		t.Fatal(got)
	}
	for _, m := range got.Members {
		if len(m.Verbs) == 0 || m.Conflict != (m.Name != "desk") || m.Due != (m.Name != "desk") {
			t.Fatal(m)
		}
	}
	native(t, false, "status", "--state", lab.root, "--all", "--in-circle", "aux")
}
