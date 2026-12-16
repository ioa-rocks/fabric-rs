package interop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	ma "github.com/multiformats/go-multiaddr"
	"ioa.rocks/fabric/admission"
)

// Use the same Go input path as a stopped gate, not a native workspace.
func TestGateTrial(t *testing.T) {
	f := newMeshFixture(t)
	config, err := f.stateDir.LoadConfig()
	must(t, err)
	config.QueueHost = true
	config.AnnounceAddrs = []string{"/dns4/localhost/tcp/4517"}
	must(t, f.stateDir.SaveConfig(config))
	must(t, os.Chmod(f.storeDir, 0700))
	args := []string{"mesh", "--state", f.stateDir.Path, "--store", f.storeDir, "--gate-trial"}
	native(t, false, append(args, f.anchor.ID().String())...) // Never run this mode without a deadline.
	native(t, false, append(args, f.other.ID().String(), "--seconds", "1")...)
	before, err := os.ReadFile(f.rosterPath)
	must(t, err)
	f.seed(f.other.Addrs())
	wait, stop := f.start("--gate-trial", f.anchor.ID().String(), "--no-tun", "--seconds", "25")
	wait("Authenticated anchor ", "Authenticated other ")
	_, err = admission.RemoteList(f.ctx, f.anchor, f.local)
	must(t, err)
	gate := peer.AddrInfo{ID: f.local, Addrs: f.other.Peerstore().Addrs(f.local)}
	_, err = client.Reserve(f.ctx, f.other, gate)
	must(t, err)
	// Require a real ping over the reserved circuit, not just a relay advertisement.
	must(t, f.anchor.Network().ClosePeer(f.other.ID()))
	f.anchor.Peerstore().ClearAddrs(f.other.ID())
	route := ma.StringCast("/p2p/" + f.local.String() + "/p2p-circuit")
	checkCircuit(t, f.ctx, f.anchor, peer.AddrInfo{ID: f.other.ID(), Addrs: []ma.Multiaddr{route}})
	stop()
	after, err := os.ReadFile(f.rosterPath)
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("trial rewrote Go roster")
	}
	for _, name := range []string{"vault", "astral"} {
		if _, err := os.Stat(filepath.Join(f.storeDir, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s store", name)
		}
	}

	dst := filepath.Join(t.TempDir(), "imported")
	promote := []string{"import-gate", "--from", f.stateDir.Path, "--state", dst,
		"--trial-store", f.storeDir, "--queue-admin", f.anchor.ID().String(), "--peer"}
	native(t, false, append(promote, f.other.ID().String())...)
	promote = append(promote, f.local.String())
	socket := filepath.Join(f.stateDir.Path, "control.sock")
	must(t, os.WriteFile(socket, nil, 0600))
	native(t, true, append(promote, "--check")...)
	native(t, false, promote...)
	must(t, os.Remove(socket))
	key := filepath.Join(filepath.Dir(f.rosterPath), "user.key.age")
	must(t, os.WriteFile(key, nil, 0600))
	native(t, false, promote...)
	must(t, os.Remove(key))
	native(t, true, promote...)
	native(t, false, promote...)
	// The third member was learned only during the trial.
	if !strings.Contains(native(t, true, "circle", "list", "--state", dst), f.other.ID().String()) {
		t.Fatal("lost trial membership")
	}
}
