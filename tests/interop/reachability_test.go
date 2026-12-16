package interop

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	nat "github.com/libp2p/go-libp2p/p2p/protocol/autonatv2"
	"github.com/libp2p/go-libp2p/p2p/protocol/autonatv2/pb"
	"github.com/libp2p/go-msgio/pbio"
	ma "github.com/multiformats/go-multiaddr"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/fabricnet"
	"ioa.rocks/fabric/statement"
)

func TestAutoNATGate(t *testing.T) {
	lab := newGateLab(t)
	wait, _ := nativeNode(t, lab.root, "--relay", "--listed", "--announce", lab.addr)
	gate, err := peer.AddrInfoFromString(wait("Listening "))
	must(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	caller := node(t)
	const nonce = 123456789
	got := make(chan uint64, 1)
	caller.SetStreamHandler(nat.DialBackProtocol, func(s network.Stream) {
		defer s.Close()
		var msg pb.DialBack
		if pbio.NewDelimitedReader(s, 64).ReadMsg(&msg) == nil && s.Conn().RemotePeer() != gate.ID {
			got <- msg.Nonce
			_ = pbio.NewDelimitedWriter(s).WriteMsg(&pb.DialBackResponse{})
		}
	})
	lab.connect(t, ctx, *gate, caller, "caller", cert.CmdMember)
	wait("Authenticated caller ")
	s, err := caller.NewStream(ctx, gate.ID, nat.DialProtocol)
	must(t, err)
	must(t, s.SetDeadline(time.Now().Add(8*time.Second)))
	defer s.Close()
	// Only the second address has the requester's observed IP.
	req := pb.DialRequest{Nonce: nonce, Addrs: [][]byte{ma.StringCast("/ip4/127.0.0.2/tcp/1234").Bytes(), caller.Addrs()[0].Bytes()}}
	must(t, pbio.NewDelimitedWriter(s).WriteMsg(&pb.Message{Msg: &pb.Message_DialRequest{DialRequest: &req}}))
	var msg pb.Message
	must(t, pbio.NewDelimitedReader(s, 4096).ReadMsg(&msg))
	reply := msg.GetDialResponse()
	if reply.GetStatus() != pb.DialResponse_OK || reply.GetAddrIdx() != 1 || reply.GetDialStatus() != pb.DialStatus_OK {
		t.Fatal(reply)
	}
	select {
	case n := <-got:
		if n != nonce {
			t.Fatal(n)
		}
	case <-ctx.Done():
		t.Fatal("missing callback")
	}
}

func TestAutoNATClient(t *testing.T) {
	lab := newGateLab(t)
	oracle := node(t)
	public, err := oracle.ID().ExtractPublicKey()
	must(t, err)
	raw, err := public.Raw()
	must(t, err)
	own, err := cert.Issue(lab.key, ed25519.PublicKey(raw), cert.CmdMember, cert.Meta{Name: "oracle"}, time.Now().Add(-time.Minute), time.Hour)
	must(t, err)
	table := fabricnet.NewMemberStore(statement.NewDIDRoot(lab.did))
	t.Cleanup(table.Close)
	auth := fabricnet.NewAuthService(oracle, table, own, 30*time.Second, nil)
	t.Cleanup(auth.Close)
	callback := node(t)
	result := make(chan error, 1)
	oracle.SetStreamHandler(nat.DialProtocol, func(s network.Stream) {
		defer s.Close()
		result <- verifyAddress(t.Context(), s, callback, lab.addr)
	})
	pin := oracle.Addrs()[0].String() + "/p2p/" + oracle.ID().String()
	wait, _ := nativeNode(t, lab.root, "--pin", pin)
	wait("Authenticated oracle ")
	select {
	case err := <-result:
		must(t, err)
	case <-time.After(12 * time.Second):
		t.Fatal("no v2 request to authenticated pin")
	}
	eventually(t, func() bool {
		var report struct {
			Reachable []string `json:"reachable_addrs"`
		}
		must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root)), &report))
		return len(report.Reachable) == 1 && report.Reachable[0] == lab.addr
	})
}

func verifyAddress(parent context.Context, s network.Stream, callback host.Host, expected string) error {
	_ = s.SetDeadline(time.Now().Add(8 * time.Second))
	r, w := pbio.NewDelimitedReader(s, 4096), pbio.NewDelimitedWriter(s)
	var msg pb.Message
	if err := r.ReadMsg(&msg); err != nil {
		return err
	}
	request := msg.GetDialRequest()
	if len(request.GetAddrs()) != 1 {
		return fmt.Errorf("wrong address count")
	}
	addr, err := ma.NewMultiaddrBytes(request.Addrs[0])
	if err != nil || addr.String() != expected {
		return fmt.Errorf("unexpected endpoint %v", addr)
	}
	challenge := &pb.DialDataRequest{NumBytes: 30001}
	if err := w.WriteMsg(&pb.Message{Msg: &pb.Message_DialDataRequest{DialDataRequest: challenge}}); err != nil {
		return err
	}
	for left := int(challenge.NumBytes); left > 0; {
		var data pb.Message
		if err := r.ReadMsg(&data); err != nil {
			return err
		}
		n := len(data.GetDialDataResponse().GetData())
		if n == 0 || n > left {
			return fmt.Errorf("incorrect challenge answer")
		}
		left -= n
	}
	ctx, cancel := context.WithTimeout(parent, 5*time.Second)
	defer cancel()
	target := peer.AddrInfo{ID: s.Conn().RemotePeer(), Addrs: []ma.Multiaddr{addr}}
	if err := callback.Connect(ctx, target); err != nil {
		return err
	}
	back, err := callback.NewStream(ctx, target.ID, nat.DialBackProtocol)
	if err != nil {
		return err
	}
	defer back.Close()
	_ = back.SetDeadline(time.Now().Add(3 * time.Second))
	if err := pbio.NewDelimitedWriter(back).WriteMsg(&pb.DialBack{Nonce: request.Nonce}); err != nil {
		return err
	}
	if err := pbio.NewDelimitedReader(back, 64).ReadMsg(&pb.DialBackResponse{}); err != nil {
		return err
	}
	return w.WriteMsg(&pb.Message{Msg: &pb.Message_DialResponse{DialResponse: &pb.DialResponse{Status: pb.DialResponse_OK, DialStatus: pb.DialStatus_OK}}})
}
