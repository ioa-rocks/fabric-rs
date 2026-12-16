// Optional transport check compiled against the sibling Go node's module.
package interop

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	libp2p "github.com/libp2p/go-libp2p"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/relay"
	"github.com/libp2p/go-libp2p/p2p/protocol/ping"
	ma "github.com/multiformats/go-multiaddr"
)

func node(t *testing.T) host.Host {
	t.Helper()
	h, err := libp2p.New(libp2p.ListenAddrStrings("/ip4/127.0.0.1/tcp/0"), libp2p.EnableRelay())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { h.Close() })
	return h
}

func rustNode(t *testing.T, ctx context.Context, ready string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithCancel(ctx)
	t.Cleanup(cancel)
	bin := os.Getenv("FABRIC_RS")
	key := filepath.Join(t.TempDir(), "device.key")
	id, err := exec.CommandContext(ctx, bin, "init", key).Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, append([]string{"run", key}, args...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cancel(); cmd.Wait() })
	scanner := bufio.NewScanner(out)
	expected := "Listening " + ready + "/p2p/" + strings.TrimSpace(string(id))
	for scanner.Scan() {
		if scanner.Text() == expected {
			return strings.TrimPrefix(expected, "Listening ")
		}
	}
	t.Fatalf("did not see %s, scanner error %v", expected, scanner.Err())
	return ""
}

func TestRustLighthouse(t *testing.T) {
	var hold time.Duration
	if os.Getenv("FABRIC_LONG_RELAY") == "1" {
		hold = 125 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), hold+15*time.Second)
	defer cancel()
	caller, callee, stranger := node(t), node(t), node(t)
	socket, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", socket.Addr().(*net.TCPAddr).Port)
	socket.Close()
	relayAddr := rustNode(t, ctx, addr, "--listen", addr, "--announce", addr,
		"--listed", "--relay", "--slots", "0", "--member", caller.ID().String(), "--member", callee.ID().String())
	relay, err := peer.AddrInfoFromString(relayAddr)
	if err != nil {
		t.Fatal(err)
	}
	if err := stranger.Connect(ctx, *relay); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Reserve(ctx, stranger, *relay); err == nil {
		t.Fatal("stranger reserved a slot")
	}
	reservation, err := client.Reserve(ctx, callee, *relay)
	must(t, err)

	target := peer.AddrInfo{ID: callee.ID(), Addrs: []ma.Multiaddr{ma.StringCast(relayAddr + "/p2p-circuit")}}
	if err := stranger.Connect(ctx, target); err == nil {
		t.Fatal("stranger established a circuit")
	}
	checkCircuit(t, ctx, caller, target)
	checkBulkCircuit(t, ctx, caller, callee, hold)
	if reservation.LimitDuration < 24*time.Hour || reservation.LimitData < 1<<40 {
		t.Fatalf("unexpected relay limits %v, %d bytes", reservation.LimitDuration, reservation.LimitData)
	}
}

// A short ping passes even if the relay cuts off a file transfer or TUN
// connection after 128 KiB. Check a pinned circuit in both directions.
func checkBulkCircuit(t *testing.T, ctx context.Context, caller, callee host.Host, hold time.Duration) {
	t.Helper()
	const protocol = "/test/bulk/1"
	const size = 1 << 20
	deadline, _ := ctx.Deadline()
	callee.SetStreamHandler(protocol, func(stream network.Stream) {
		defer stream.Close()
		stream.SetDeadline(deadline)
		hash := sha256.New()
		if _, err := io.CopyN(hash, stream, size); err != nil {
			stream.Reset()
			return
		}
		// In the long run, keep this very stream past the old time limit.
		select {
		case <-time.After(hold):
			stream.Write(hash.Sum(nil))
		case <-ctx.Done():
			stream.Reset()
		}
	})
	stream, err := caller.NewStream(network.WithAllowLimitedConn(ctx, "relay transfer"), callee.ID(), protocol)
	must(t, err)
	defer stream.Close()
	must(t, stream.SetDeadline(deadline))
	if _, err := stream.Conn().RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatal("transfer bypassed relay")
	}
	hash := sha256.New()
	_, err = io.CopyN(io.MultiWriter(stream, hash), rand.Reader, size)
	must(t, err)
	reply := make([]byte, sha256.Size)
	_, err = io.ReadFull(stream, reply)
	must(t, err)
	if !bytes.Equal(reply, hash.Sum(nil)) {
		t.Fatal("relayed data mismatch")
	}
}

func TestGoLighthouse(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	caller, lighthouse := node(t), node(t)
	// The Go relay normally omits loopback from reservations.
	service, err := relay.New(lighthouse, relay.WithInfiniteLimits(),
		relay.WithReservationAddressFilter(func(ma.Multiaddr) bool { return true }))
	if err != nil {
		t.Fatal(err)
	}
	defer service.Close()
	pin := lighthouse.Addrs()[0].String() + "/p2p/" + lighthouse.ID().String()
	addr := rustNode(t, ctx, pin+"/p2p-circuit", "--lighthouse", pin,
		"--member", lighthouse.ID().String(), "--member", caller.ID().String())
	target, err := peer.AddrInfoFromString(addr)
	if err != nil {
		t.Fatal(err)
	}
	checkCircuit(t, ctx, caller, *target)
}

func checkCircuit(t *testing.T, ctx context.Context, caller host.Host, target peer.AddrInfo) {
	t.Helper()
	if err := caller.Connect(ctx, target); err != nil {
		t.Fatal(err)
	}
	links := caller.Network().ConnsToPeer(target.ID)
	if len(links) != 1 {
		t.Fatalf("expected a single link, got %d", len(links))
	}
	if _, err := links[0].RemoteMultiaddr().ValueForProtocol(ma.P_CIRCUIT); err != nil {
		t.Fatal("expected a circuit")
	}
	select {
	case result := <-ping.Ping(network.WithAllowLimitedConn(ctx, "test"), caller, target.ID):
		if result.Error != nil || result.RTT == 0 {
			t.Fatalf("ping failed %+v", result)
		}
		t.Logf("Relayed ping, RTT %v", result.RTT)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
