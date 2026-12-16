package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/record"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/fabricnet"
	"ioa.rocks/fabric/state"
	"ioa.rocks/fabric/statement"
)

func eventually(t *testing.T, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(6 * time.Second)
	for !check() {
		if time.Now().After(deadline) {
			t.Fatal("condition did not converge")
		}
		time.Sleep(25 * time.Millisecond)
	}
}

type meshFixture struct {
	ctx                   context.Context
	signer                ed25519.PrivateKey
	did                   string
	stateDir              state.Dir
	storeDir, rosterPath  string
	local                 peer.ID
	anchor, other         host.Host
	first, second         *cert.Cert
	anchorTable           *fabricnet.PeerTable
	otherTable            *fabricnet.PeerTable
	anchorAuth, otherAuth *fabricnet.AuthService
	gossip                *fabricnet.EventSync
	seed                  func([]ma.Multiaddr) []byte
	start                 func(...string) (func(...string), func())
}

func newMeshFixture(t *testing.T) meshFixture {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	t.Cleanup(cancel)
	root, signer, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	did := cert.DIDForKey(root)
	stateDir := state.Dir{Path: t.TempDir()}
	storeDir := t.TempDir()
	key, _, err := stateDir.EnsureDeviceKey()
	must(t, err)
	local, err := peer.IDFromPrivateKey(key)
	must(t, err)
	issue := func(id peer.ID, name string) *cert.Cert {
		public, err := id.ExtractPublicKey()
		must(t, err)
		bytes, err := public.Raw()
		must(t, err)
		c, err := cert.Issue(signer, ed25519.PublicKey(bytes), cert.CmdMember, cert.Meta{Name: name}, time.Now().Add(-time.Minute), time.Hour)
		must(t, err)
		return c
	}
	anchor, other := node(t), node(t)
	own, first, second := issue(local, "rust"), issue(anchor.ID(), "anchor"), issue(other.ID(), "other")
	must(t, stateDir.SaveCert(own))
	cfg := state.Config{CircleDID: did, ListenAddrs: []string{"/ip4/127.0.0.1/tcp/0"}, Bootstrap: []string{anchor.Addrs()[0].String() + "/p2p/" + anchor.ID().String()}}
	must(t, stateDir.SaveConfig(cfg))
	held, err := circle.Hold(circle.Root(stateDir.Path), did)
	must(t, err)
	firstRaw, err := first.Marshal()
	must(t, err)
	roster, err := cbor.Marshal([][]byte{firstRaw})
	must(t, err)
	must(t, os.WriteFile(circle.DevicesPath(held), roster, 0600))

	anchorTable := fabricnet.NewMemberStore(statement.NewDIDRoot(did))
	t.Cleanup(anchorTable.Close)
	otherTable := fabricnet.NewMemberStore(statement.NewDIDRoot(did))
	t.Cleanup(otherTable.Close)
	anchorTable.AddMember(other.ID(), second)
	anchorAuth := fabricnet.NewAuthService(anchor, anchorTable, first, 10*time.Second, nil)
	t.Cleanup(anchorAuth.Close)
	otherAuth := fabricnet.NewAuthService(other, otherTable, second, 10*time.Second, nil)
	t.Cleanup(otherAuth.Close)
	gossip := fabricnet.NewEventSync(anchor, anchorTable)
	t.Cleanup(gossip.Close)
	anchorAuth.SetOnAuthenticated(gossip.ExchangeAsync)
	seed := func(addrs []ma.Multiaddr) []byte {
		t.Helper()
		rec := peer.PeerRecordFromAddrInfo(peer.AddrInfo{ID: other.ID(), Addrs: addrs})
		envelope, err := record.Seal(rec, other.Peerstore().PrivKey(other.ID()))
		must(t, err)
		raw, err := envelope.Marshal()
		must(t, err)
		gossip.SeedRecords([][]byte{raw})
		return raw
	}
	start := func(extra ...string) (func(...string), func()) {
		t.Helper()
		cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "mesh", "--state", stateDir.Path, "--store", storeDir)
		cmd.Args = append(cmd.Args, extra...)
		cmd.Stderr = os.Stderr
		out, err := cmd.StdoutPipe()
		must(t, err)
		must(t, cmd.Start())
		lines := make(chan string, 100)
		go func() {
			defer close(lines)
			scanner := bufio.NewScanner(out)
			for scanner.Scan() {
				lines <- scanner.Text()
			}
		}()
		stopped := false
		stop := func() {
			if !stopped {
				stopped = true
				cmd.Process.Kill()
				cmd.Wait()
			}
		}
		t.Cleanup(stop)
		wait := func(prefixes ...string) {
			t.Helper()
			timer := time.NewTimer(7 * time.Second)
			defer timer.Stop()
			for len(prefixes) > 0 {
				select {
				case line, ok := <-lines:
					if !ok {
						t.Fatalf("node exited waiting for %q", prefixes)
					}
					t.Log(line)
					for i, prefix := range prefixes {
						if strings.HasPrefix(line, prefix) {
							prefixes = append(prefixes[:i], prefixes[i+1:]...)
							break
						}
					}
				case <-timer.C:
					t.Fatalf("timeout waiting for %q", prefixes)
				}
			}
		}
		return wait, stop
	}
	return meshFixture{
		ctx: ctx, signer: signer, did: did, stateDir: stateDir, storeDir: storeDir,
		rosterPath: circle.DevicesPath(held), local: local, anchor: anchor, other: other,
		first: first, second: second, anchorTable: anchorTable, otherTable: otherTable, anchorAuth: anchorAuth,
		otherAuth: otherAuth, gossip: gossip, seed: seed, start: start,
	}
}

func (f meshFixture) reserve(t *testing.T) ma.Multiaddr {
	t.Helper()
	ctx, anchor, other := f.ctx, f.anchor, f.other
	service, err := relay.New(anchor, relay.WithInfiniteLimits(),
		relay.WithReservationAddressFilter(func(ma.Multiaddr) bool { return true }))
	must(t, err)
	t.Cleanup(func() { service.Close() })
	_, err = client.Reserve(ctx, other, peer.AddrInfo{ID: anchor.ID(), Addrs: anchor.Addrs()})
	must(t, err)
	route := ma.StringCast(anchor.Addrs()[0].String() + "/p2p/" + anchor.ID().String() + "/p2p-circuit")

	return route
}

func TestMeshRelayRenewal(t *testing.T) {
	f := newMeshFixture(t)
	resources := relay.DefaultResources()
	resources.ReservationTTL = 6 * time.Second
	service, err := relay.New(f.anchor, relay.WithResources(resources), relay.WithInfiniteLimits(),
		relay.WithReservationAddressFilter(func(ma.Multiaddr) bool { return true }))
	must(t, err)
	defer service.Close()
	route := ma.StringCast(f.anchor.Addrs()[0].String() + "/p2p/" + f.anchor.ID().String() + "/p2p-circuit")
	wait, stop := f.start()
	defer stop()
	wait("Reserved " + route.String() + "/p2p/" + f.local.String())
	expiry := time.Now().Add(resources.ReservationTTL)
	renewal := "Renewed reservation on " + f.anchor.ID().String()
	wait(renewal)
	wait(renewal)
	// Open the first circuit only after the original lease would have expired.
	if time.Now().Before(expiry) {
		time.Sleep(time.Until(expiry))
	}
	checkCircuit(t, f.ctx, f.other, peer.AddrInfo{ID: f.local, Addrs: []ma.Multiaddr{route}})
	wait("Authenticated other " + f.other.ID().String() + " via relay")
}

func TestMeshRelayRecovery(t *testing.T) {
	f := newMeshFixture(t)
	ctx, anchor, other, local := f.ctx, f.anchor, f.other, f.local
	route := f.reserve(t)
	f.seed([]ma.Multiaddr{ma.StringCast("/ip4/127.0.0.1/tcp/1"), route})
	wait, stop := f.start()
	defer stop()
	name := "Authenticated other " + other.ID().String() + " via "
	wait("Reserved "+route.String()+"/p2p/"+local.String(), name+"relay", "Ping "+other.ID().String()+" via relay")
	hasRelay := func() bool {
		env := anchor.Peerstore().(peerstore.CertifiedAddrBook).GetPeerRecord(local)
		if env == nil {
			return false
		}
		r, err := env.Record()
		must(t, err)
		for _, addr := range r.(*peer.PeerRecord).Addrs {
			if addr.Equal(route) {
				return true
			}
		}
		return false
	}
	eventually(t, hasRelay)
	// A new signed address triggers a direct probe while the relay is in use.
	reject, err := net.Listen("tcp4", "127.0.0.1:0")
	must(t, err)
	defer reject.Close()
	bad, err := ma.NewMultiaddr("/ip4/127.0.0.1/tcp/" + fmt.Sprint(reject.Addr().(*net.TCPAddr).Port))
	must(t, err)
	f.seed([]ma.Multiaddr{bad, route})
	f.gossip.ExchangeAsync(local)
	must(t, reject.(*net.TCPListener).SetDeadline(time.Now().Add(5*time.Second)))
	attempt, err := reject.Accept()
	must(t, err)
	attempt.Close()
	links := other.Network().ConnsToPeer(local)
	if len(links) != 1 {
		t.Fatal("expected only the circuit to survive")
	}
	if _, err := links[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatal("expected a circuit")
	}
	result := <-ping.Ping(network.WithAllowLimitedConn(ctx, "test"), other, local)
	must(t, result.Error)
	if result.RTT == 0 {
		t.Fatal("circuit ping failed after unsuccessful upgrade")
	}
	f.seed(other.Addrs())
	f.gossip.ExchangeAsync(local)
	wait(name + "direct")
	eventually(t, func() bool {
		links := other.Network().ConnsToPeer(local)
		if len(links) != 1 {
			return false
		}
		_, err := links[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT)
		return err != nil
	})
	// Revoke the hop. The direct link must stay usable and the next
	// published record must withdraw the reservation.
	otherSync := fabricnet.NewEventSync(other, f.otherTable)
	defer otherSync.Close()
	removal, err := circle.Revoke(f.signer, f.first.Payload.Aud, time.Now())
	must(t, err)
	cut, err := removal.Marshal()
	must(t, err)
	f.gossip.PublishStatements(f.did, nil, [][]byte{cut})
	wait("Withdrawn " + anchor.ID().String())
	eventually(t, func() bool {
		if len(anchor.Network().ConnsToPeer(local)) != 0 {
			return false
		}
		env := other.Peerstore().(peerstore.CertifiedAddrBook).GetPeerRecord(local)
		if env == nil {
			return false
		}
		r, err := env.Record()
		must(t, err)
		for _, addr := range r.(*peer.PeerRecord).Addrs {
			if _, err := addr.ValueForProtocol(ma.P_CIRCUIT); err == nil {
				return false
			}
		}
		return len(r.(*peer.PeerRecord).Addrs) > 0
	})
}

func TestMeshRelayFirst(t *testing.T) {
	f := newMeshFixture(t)
	other := f.other
	route := f.reserve(t)
	// Direct contact is possible from the outset. The diagnostic must
	// demonstrate the circuit first and then return to normal dialing.
	first, err := f.first.Marshal()
	must(t, err)
	second, err := f.second.Marshal()
	must(t, err)
	roster, err := cbor.Marshal([][]byte{first, second})
	must(t, err)
	must(t, os.WriteFile(f.rosterPath, roster, 0600))
	f.seed(append(other.Addrs(), route))
	wait, stop := f.start("--relay-first", other.ID().String(), "--seconds", "8")
	defer stop()
	name := "Authenticated other " + other.ID().String() + " via "
	// The remote may dial back first, as happens when replacing a running node.
	wait("Authenticated anchor ")
	eventually(t, func() bool { return len(f.anchor.Peerstore().Addrs(f.local)) > 0 })
	direct := f.anchor.Peerstore().PeerInfo(f.local)
	_ = other.Connect(f.ctx, direct) // Rust may close before Connect returns.
	wait("Deferring direct connection", name+"relay")
	wait(name + "direct")
	wait("Mesh trial finished after 8s")
}

// A single Go anchor knows the third peer. Rust must learn its address
// and membership together and recover them after an abrupt process exit.
func TestMeshPersistence(t *testing.T) {
	f := newMeshFixture(t)
	ctx, anchor, other, local := f.ctx, f.anchor, f.other, f.local
	stateDir, storeDir, start := f.stateDir, f.storeDir, f.start
	anchorAuth, otherAuth, gossip := f.anchorAuth, f.otherAuth, f.gossip
	signer, second, did := f.signer, f.second, f.did
	firstRaw, err := f.first.Marshal()
	must(t, err)
	raw := f.seed(other.Addrs())
	failStart := func(dir, want string) {
		t.Helper()
		bounded, stop := context.WithTimeout(ctx, 2*time.Second)
		defer stop()
		out, err := exec.CommandContext(bounded, os.Getenv("FABRIC_RS"), "mesh", "--state", stateDir.Path, "--store", dir).CombinedOutput()
		if err == nil || !strings.Contains(string(out), want) {
			t.Fatalf("expected %q, got %v %s", want, err, out)
		}
	}
	nested := filepath.Join(stateDir.Path, "test-store")
	failStart(nested, "outside Go state")
	if _, err := os.Stat(nested); !os.IsNotExist(err) {
		t.Fatal("modified Go input")
	}
	wait, stop := start()
	wait("Authenticated other ")
	failStart(t.TempDir(), "device key in use")
	eventually(t, func() bool {
		envelope := anchor.Peerstore().(peerstore.CertifiedAddrBook).GetPeerRecord(local)
		if envelope == nil {
			return false
		}
		r, err := envelope.Record()
		if err != nil {
			return false
		}
		pr := r.(*peer.PeerRecord)
		return pr.Seq > 1_000_000_000_000_000_000 && len(pr.Addrs) > 0
	})
	stop()
	eventually(t, func() bool { return len(other.Network().ConnsToPeer(local)) == 0 })
	path := filepath.Join(storeDir, "mesh.cbor")
	saved, err := os.ReadFile(path)
	must(t, err)
	var snapshot struct {
		Circle struct {
			Admissions [][]byte `cbor:"a"`
		} `cbor:"circle"`
		Records []struct {
			Raw []byte `cbor:"raw"`
		} `cbor:"records"`
	}
	must(t, cbor.Unmarshal(saved, &snapshot))
	stale, err := second.Marshal()
	must(t, err)
	var haveAdmission, haveAddress bool
	for _, a := range snapshot.Circle.Admissions {
		haveAdmission = haveAdmission || bytes.Equal(a, stale)
	}
	for _, r := range snapshot.Records {
		haveAddress = haveAddress || bytes.Equal(r.Raw, raw)
	}
	if !haveAdmission || !haveAddress {
		t.Fatal("missing signed discovery data on disk")
	}

	// Take the sole bootstrap listener offline. Neither side can initiate sync.
	listeners := anchor.Network().ListenAddresses()
	anchor.Network().(*swarm.Swarm).ListenClose(listeners...)
	wait, stop = start()
	wait("Authenticated other ")
	if len(anchor.Network().ConnsToPeer(local)) != 0 {
		t.Fatal("anchor still connected")
	}
	stop()
	eventually(t, func() bool { return len(other.Network().ConnsToPeer(local)) == 0 })
	must(t, anchor.Network().Listen(listeners...))
	wait, stop = start()
	wait("Authenticated anchor ", "Authenticated other ")
	eventually(t, func() bool { _, ok := anchorAuth.Handshake(local); return ok })
	removal, err := circle.Revoke(signer, second.Payload.Aud, time.Now())
	must(t, err)
	revoked, err := removal.Marshal()
	must(t, err)
	gossip.PublishStatements(did, nil, [][]byte{revoked})
	wait("Withdrawn " + other.ID().String())
	eventually(t, func() bool { return len(other.Network().ConnsToPeer(local)) == 0 })
	stop()
	// Reintroduce the stale credential in the Go input on restart.
	roster, err := cbor.Marshal([][]byte{firstRaw, stale})
	must(t, err)
	must(t, os.WriteFile(f.rosterPath, roster, 0600))
	wait, stop = start()
	wait("Authenticated anchor ")
	gossip.PublishStatements(did, [][]byte{stale}, nil)
	time.Sleep(1200 * time.Millisecond)
	if len(other.Network().ConnsToPeer(local)) != 0 {
		t.Fatal("replayed admission resurrected removed member")
	}
	// Only a restoration acknowledging the removal may bring the peer back.
	otherKey, err := second.DeviceKey()
	must(t, err)
	removalID := removal.Stmt.ID()
	restored, err := circle.Issue(signer, nil, did, otherKey, time.Now(), time.Hour, circle.Terms{Verbs: circle.DeviceVerbs, Meta: &statement.Meta{Name: "other"}, Acks: [][]byte{removalID[:]}})
	must(t, err)
	restoredCert, err := cert.FromStatement(restored.Stmt)
	must(t, err)
	otherAuth.SetOwn(restoredCert)
	restoredRaw, err := restored.Stmt.Bytes()
	must(t, err)
	gossip.PublishStatements(did, [][]byte{restoredRaw}, nil)
	wait("Authenticated other ")

	// A compromise must also stop the next launch on the old root.
	next, _, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	handover, err := statement.Handover(signer, next, did, true, time.Now(), nil)
	must(t, err)
	history, err := handover.Bytes()
	must(t, err)
	gossip.PublishHandover(did, history)
	eventually(t, func() bool { return len(anchor.Network().ConnsToPeer(local)) == 0 })
	stop()
	failStart(storeDir, "local admission expired or revoked")
	info, err := os.Stat(path)
	must(t, err)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("snapshot mode %v", info.Mode())
	}
	must(t, os.WriteFile(path, []byte("corrupt"), 0600))
	failStart(storeDir, "Rust snapshot")
}
