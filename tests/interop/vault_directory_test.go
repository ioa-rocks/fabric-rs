package interop

import (
	"bytes"
	"testing"
	"time"

	"ioa.rocks/fabric/vault/daemon"
)

// Go and Rust both serve and consume the presence and placement protocols.
func TestVaultDirectory(t *testing.T) {
	owner, leaf, b, fd := downloadPair(t)
	raw := vaultData(t, 32001)
	obj, err := owner.api.Put(b.ID, "data", bytes.NewReader(raw), nil)
	must(t, err)
	awaitObject(t, leaf, b.ID, obj)
	must(t, owner.api.Sub(b.ID, "full"))
	keep := int64(2 * mib)
	must(t, leaf.api.Place(b.ID, "cache", nil, &keep))
	// Both implementations answer listings immediately and refresh stale
	// reports in the background. Go caches a response for ten seconds.
	until := time.Now().Add(25 * time.Second)
	var seenByGo, seenByRust []daemon.PeerPlacement
	for {
		local, err := owner.api.Buckets()
		must(t, err)
		remote, err := leaf.api.Buckets()
		must(t, err)
		seenByRust = local[0].Peers
		seenByGo = remote[0].Peers
		if len(seenByGo) == 1 && len(seenByRust) == 1 {
			r, g := seenByRust[0], seenByGo[0]
			if r.PeerID == fd.Host.ID().String() && r.Name == "leaf" && r.Connected && r.At > 0 && r.Mode == "cache" && r.Keep == keep && r.Objects == 1 && r.Files == 1 && r.Held == 0 &&
				g.Name == "desk" && g.Connected && g.At > 0 && g.Mode == "full" && g.Objects == 1 && g.Files == 1 && g.Held == 1 {
				break
			}
		}
		if time.Now().After(until) {
			t.Fatalf("Go saw %+v, Rust saw %+v", seenByGo, seenByRust)
		}
		time.Sleep(200 * time.Millisecond)
	}
	status, err := owner.api.Status()
	must(t, err)
	if len(status.Peers) != 1 || !status.Peers[0].Vault || status.Peers[0].Version != daemon.Version ||
		len(status.Peers[0].Shared) != 1 || status.Peers[0].Shared[0] != "lab" {
		t.Fatal(status.Peers)
	}
	other, err := leaf.api.Status()
	must(t, err)
	if len(other.Peers) != 1 || !other.Peers[0].Vault || other.Peers[0].Version != status.Version ||
		len(other.Peers[0].Circles) != 1 || other.Peers[0].Circles[0].DID != b.Owner || other.Peers[0].Circles[0].Name != "lab" {
		t.Fatal(other.Peers)
	}
}

func TestVaultDirectoryOffline(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	stop := leaf.start(t)
	awaitVault(t, "placement advertised", func() bool {
		rows, err := owner.api.Buckets()
		return err == nil && len(rows) == 1 && len(rows[0].Peers) == 1 && rows[0].Peers[0].Connected && rows[0].Peers[0].Mode == ""
	})
	stop()
	awaitVault(t, "disconnected placement", func() bool {
		rows, err := owner.api.Buckets()
		return err == nil && len(rows) == 1 && len(rows[0].Peers) == 1 && !rows[0].Peers[0].Connected && rows[0].Peers[0].At > 0 && rows[0].ID == b.ID
	})
}
