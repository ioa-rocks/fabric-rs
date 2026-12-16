package interop

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/record"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/fabricnet"
	"ioa.rocks/fabric/state"
	"ioa.rocks/fabric/statement"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// The Go side uses Fabric's own v2 handshake, not a test codec.
func TestProbe(t *testing.T) {
	root, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	did := cert.DIDForKey(root)
	dir := state.Dir{Path: t.TempDir()}
	key, _, err := dir.EnsureDeviceKey()
	must(t, err)
	id, err := peer.IDFromPrivateKey(key)
	must(t, err)
	issue := func(pub []byte, name string) *cert.Cert {
		c, err := cert.Issue(signer, ed25519.PublicKey(pub), cert.CmdMember, cert.Meta{Name: name}, time.Now().Add(-time.Minute), time.Hour)
		must(t, err)
		return c
	}
	pub, err := key.GetPublic().Raw()
	must(t, err)
	local := issue(pub, "local")
	must(t, dir.SaveCert(local))
	remote := node(t)
	pub, err = remote.Peerstore().PubKey(remote.ID()).Raw()
	must(t, err)
	member := issue(pub, "remote")
	store := fabricnet.NewMemberStore(statement.NewDIDRoot(did))
	defer store.Close()
	service := fabricnet.NewAuthService(remote, store, member, 30*time.Second, nil)
	defer service.Close()
	must(t, dir.SaveConfig(state.Config{CircleDID: did, ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}}))
	// The only address source is the signed cache.
	envelope, err := record.Seal(peer.PeerRecordFromAddrInfo(peer.AddrInfo{ID: remote.ID(), Addrs: remote.Addrs()}), remote.Peerstore().PrivKey(remote.ID()))
	must(t, err)
	addresses, err := envelope.Marshal()
	must(t, err)
	must(t, dir.SaveRecords([][]byte{addresses}))
	held, err := circle.Hold(circle.Root(dir.Path), did)
	must(t, err)
	raw, err := member.Marshal()
	must(t, err)
	roster, err := cbor.Marshal([][]byte{raw})
	must(t, err)
	must(t, os.WriteFile(circle.DevicesPath(held), roster, 0600))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	authenticated := make(chan peer.ID, 1)
	service.SetOnAuthenticated(func(p peer.ID) {
		select {
		case authenticated <- p:
		default:
		}
	})
	run := func() ([]byte, error) {
		return exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "probe", "--state", dir.Path, "--seconds", "1").CombinedOutput()
	}
	out, err := run()
	if err != nil || !strings.Contains(string(out), "Verified remote (auth/2 + ping)") {
		t.Fatalf("probe failed %v %s", err, out)
	}
	select {
	case who := <-authenticated:
		if who != id {
			t.Fatal("unexpected identity")
		}
	default:
		t.Fatal("Go did not authenticate the probe")
	}
	must(t, os.WriteFile(dir.ControlSocketPath(), nil, 0600))
	if out, err := run(); err == nil || !strings.Contains(string(out), "Go control socket present") {
		t.Fatalf("failed to guard active state %v %s", err, out)
	}
	must(t, os.Remove(dir.ControlSocketPath()))
	addresses[len(addresses)-1] ^= 1
	must(t, dir.SaveRecords([][]byte{addresses}))
	if out, err := run(); err == nil || strings.Contains(string(out), "Connected remote") {
		t.Fatalf("accepted invalid address record %v %s", err, out)
	}
	addresses[len(addresses)-1] ^= 1
	must(t, dir.SaveRecords([][]byte{addresses}))
	expired, err := cert.Issue(signer, ed25519.PublicKey(pub), cert.CmdMember, cert.Meta{}, time.Now().Add(-time.Hour), time.Minute)
	must(t, err)
	service.SetOwn(expired)
	if out, err := run(); err == nil || !strings.Contains(string(out), "admission window") {
		t.Fatalf("accepted expired admission %v %s", err, out)
	}
	// The same circle signed this certificate, but for a different device.
	service.SetOwn(local)
	if out, err := run(); err == nil || !strings.Contains(string(out), "transport identity") {
		t.Fatalf("accepted wrong audience %v %s", err, out)
	}
	must(t, dir.SaveCert(member))
	if out, err := run(); err == nil || !strings.Contains(string(out), "device key mismatch") {
		t.Fatalf("accepted mismatched local key %v %s", err, out)
	}
	must(t, dir.SaveCert(local))
	removal, err := circle.Revoke(signer, member.Payload.Aud, time.Now())
	must(t, err)
	_, err = held.AddRevocations(time.Now(), removal)
	must(t, err)
	if out, err := run(); err == nil || !strings.Contains(string(out), "cannot evaluate revocations") {
		t.Fatalf("ignored revocation history %v %s", err, out)
	}
	must(t, os.Remove(held.RevocationsPath()))
	roster[len(roster)-1] ^= 1
	must(t, os.WriteFile(circle.DevicesPath(held), roster, 0600))
	if out, err := run(); err == nil || !strings.Contains(string(out), "signature") {
		t.Fatalf("accepted invalid signature %v %s", err, out)
	}
}
