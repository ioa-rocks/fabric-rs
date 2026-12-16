package interop

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"ioa.rocks/fabric/daemon"
)

func TestGraph(t *testing.T) {
	owner := newVault(t)
	wait, _ := nativeNode(t, owner.root)
	addr := wait("Listening ")
	local, err := peer.Decode(addr[strings.LastIndex(addr, "/")+1:])
	must(t, err)
	if text := native(t, true, "graph", "--state", owner.root); text != "no live links reported" {
		t.Fatal(text)
	}
	manage := func(args ...string) {
		t.Helper()
		native(t, true, append([]string{"circle", "--state", owner.root, "--passphrase-file", owner.pass}, args...)...)
	}
	admit := func(name string) (string, string, string) {
		t.Helper()
		root := filepath.Join(t.TempDir(), name)
		device := native(t, true, "device", "--state", root)
		manage("admit", device, "--name", name, "--gate", addr, "--out", root+".bundle")
		return root, device, wait("Member " + name + " ")
	}
	leaf, _, reporter := admit("leaf")
	_, otherDevice, other := admit("other")
	native(t, true, "join", "--state", leaf, "--listen", loopback, leaf+".bundle")
	fd := newGoMember(t, owner.root, leaf, false)
	done := make(chan error, 1)
	go func() { done <- fd.Run() }()
	t.Cleanup(func() { fd.Stop(); must(t, <-done) })
	wait("Authenticated leaf ")

	// Go opens a stream without sending a request body. Only the local
	// connection should be visible, even after Rust has learned other edges.
	readRust := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		stream, err := fd.Host.NewStream(ctx, local, daemon.LinksProtocolID)
		must(t, err)
		defer stream.Close()
		must(t, stream.SetDeadline(time.Now().Add(3*time.Second)))
		reader := bufio.NewReader(stream)
		length, err := binary.ReadUvarint(reader)
		must(t, err)
		if length > 256*1024 {
			t.Fatal(length)
		}
		data := make([]byte, length)
		_, err = io.ReadFull(reader, data)
		must(t, err)
		var links []daemon.LinkInfo
		must(t, cbor.Unmarshal(data, &links))
		if len(links) != 1 || links[0].A != local.String() || links[0].B != reporter || links[0].Transport != "tcp" || links[0].Relayed {
			t.Fatal(links)
		}
	}
	readRust()

	// Supply a reversed observation, a forged local measurement and edges
	// outside the reporter's authority. Count pulls to check cache reuse.
	rows, err := cbor.Marshal([]daemon.LinkInfo{
		{A: other, B: reporter, RTTMillis: 17.25, Transport: "quic", Relayed: true},
		{A: reporter, B: local.String(), RTTMillis: 999, Relayed: true},
		{A: local.String(), B: other},
		{A: reporter, B: "unknown"},
		{A: reporter, B: reporter},
	})
	must(t, err)
	var pulls atomic.Int32
	fd.Host.SetStreamHandler(daemon.LinksProtocolID, func(stream network.Stream) {
		defer stream.Close()
		pulls.Add(1)
		stream.Write(append(binary.AppendUvarint(nil, uint64(len(rows))), rows...))
	})
	graph := func() []daemon.LinkInfo {
		t.Helper()
		var result struct {
			Self  string
			Peers []daemon.StatusPeer
			Links []daemon.LinkInfo
		}
		must(t, json.Unmarshal([]byte(native(t, true, "graph", "--state", owner.root, "--json")), &result))
		if result.Self != local.String() || len(result.Peers) != len(result.Links) {
			t.Fatal(result)
		}
		return result.Links
	}
	links := graph()
	if len(links) != 2 {
		t.Fatal(links)
	}
	for _, link := range links {
		switch link.A {
		case local.String():
			if link.B != reporter || link.Relayed || link.Transport != "tcp" {
				t.Fatal(link)
			}
		case reporter:
			if link.B != other || !link.Relayed || link.Transport != "quic" || link.RTTMillis != 17.25 {
				t.Fatal(link)
			}
		default:
			t.Fatal(link)
		}
	}
	readRust()
	text := native(t, true, "graph", "--state", owner.root)
	if !strings.Contains(text, "desk (this node)") || !strings.Contains(text, "other") || !strings.Contains(text, "quic RELAYED") {
		t.Fatal(text)
	}
	manage("revoke", otherDevice)
	wait("Withdrawn " + other)
	if links := graph(); len(links) != 1 || links[0].B != reporter || pulls.Load() != 1 {
		t.Fatalf("after withdrawal: %v, pulls %d", links, pulls.Load())
	}
}
