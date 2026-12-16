// Generate a disposable circle. No signing key is written to either node.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/peer"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/state"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	root, signer, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	did := cert.DIDForKey(root)
	var records [][]byte
	var gate string
	for i, name := range []string{"anchor", "leaf"} {
		dir := state.Dir{Path: filepath.Join(os.Args[1], name)}
		check(os.MkdirAll(dir.Path, 0700))
		key, _, err := dir.EnsureDeviceKey()
		check(err)
		pub, err := key.GetPublic().Raw()
		check(err)
		ip := fmt.Sprintf("100.99.30.%d/24", i+1)
		member, err := cert.Issue(signer, ed25519.PublicKey(pub), cert.CmdMember, cert.Meta{Name: name, IP: ip}, time.Now().Add(-time.Minute), time.Hour)
		check(err)
		check(dir.SaveCert(member))
		raw, err := member.Marshal()
		check(err)
		records = append(records, raw)
		cfg := state.Config{Name: name, CircleDID: did, ListenAddrs: []string{"/ip4/0.0.0.0/udp/4517/quic-v1", "/ip4/0.0.0.0/tcp/4517"}}
		if i == 0 {
			id, err := peer.IDFromPrivateKey(key)
			check(err)
			gate = "/dns4/anchor/udp/4517/quic-v1/p2p/" + id.String()
		} else {
			cfg.Bootstrap = []string{gate}
		}
		check(dir.SaveConfig(cfg))
	}
	roster, err := cbor.Marshal(records)
	check(err)
	for _, name := range []string{"anchor", "leaf"} {
		held, err := circle.Hold(circle.Root(filepath.Join(os.Args[1], name)), did)
		check(err)
		check(os.WriteFile(circle.DevicesPath(held), roster, 0600))
	}
}
