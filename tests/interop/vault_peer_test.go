package interop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"ioa.rocks/fabric/vault/daemon"
	"ioa.rocks/fabric/vault/verified"
)

type holding struct {
	Committed bool   `cbor:"committed"`
	Held      []bool `cbor:"held"`
}

type blobHeader struct {
	Found bool  `cbor:"found"`
	Size  int64 `cbor:"size"`
}

func TestVaultPeerReads(t *testing.T) {
	lab := newVault(t)
	wait, _ := nativeNode(t, lab.root)
	addr := wait("Listening ")
	desk, err := peer.Decode(strings.Split(addr, "/p2p/")[1])
	must(t, err)
	var bucket daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "create", "docs")), &bucket))
	lab.cmd(t, true, "create", "other")
	data := make([]byte, 17*verified.GroupSize+383)
	_, err = rand.Read(data)
	must(t, err)
	obj, err := lab.api.Put("docs", "film", bytes.NewReader(data), nil)
	must(t, err)
	other, err := lab.api.Put("other", "private", strings.NewReader("other content"), nil)
	must(t, err)
	empty, err := lab.api.Put("docs", "empty", bytes.NewReader(nil), nil)
	must(t, err)

	path := filepath.Join(t.TempDir(), "leaf")
	id := native(t, true, "device", "--state", path)
	native(t, true, "circle", "admit", "--state", lab.root, "--passphrase-file", lab.pass, "--gate", addr, "--name", "leaf", id, "--out", path+".bundle")
	native(t, true, "join", "--state", path, path+".bundle", "--listen", loopback)
	wait("Member leaf ")
	fd := newGoMember(t, lab.root, path, false)
	done := make(chan error, 1)
	go func() { done <- fd.Run() }()
	t.Cleanup(func() { fd.Stop(); must(t, <-done) })
	wait("Authenticated leaf ")
	exchange := func(proto protocol.ID, request, reply any) []byte {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		stream, err := fd.Host.NewStream(ctx, desk, proto)
		must(t, err)
		defer stream.Close()
		must(t, stream.SetDeadline(time.Now().Add(5*time.Second)))
		must(t, cbor.NewEncoder(stream).Encode(request))
		dec := cbor.NewDecoder(stream)
		must(t, dec.Decode(reply))
		buf, err := io.ReadAll(io.LimitReader(io.MultiReader(dec.Buffered(), stream), 2<<20))
		must(t, err)
		return buf
	}
	// Membership alone must not grant catalog access. The same stream
	// protocol remains available after the permission is withdrawn.
	catalogSize := func() int {
		t.Helper()
		var snapshot struct {
			Buckets []cbor.RawMessage `cbor:"buckets"`
		}
		exchange(daemon.SyncProtocol, map[string]any{"buckets": nil}, &snapshot)
		return len(snapshot.Buckets)
	}
	placements := func() int {
		t.Helper()
		var reply struct {
			Places []map[string]any `cbor:"places"`
		}
		exchange(daemon.PlaceProtocol, struct{}{}, &reply)
		for _, p := range reply.Places {
			for key := range p {
				switch key {
				case "mode", "bucket", "keep", "files", "objects", "held", "folder":
				default:
					t.Fatal("unexpected placement field", key)
				}
			}
		}
		return len(reply.Places)
	}
	if placements() != 2 {
		t.Fatal("missing peer placements")
	}
	if catalogSize() != 2 {
		t.Fatal("missing authorized catalog")
	}
	hold := func() holding {
		t.Helper()
		var h holding
		exchange(daemon.HoldProtocol, map[string]any{"bucket": bucket.ID, "hashes": []string{obj.Blob, other.Blob, empty.Blob}}, &h)
		if len(h.Held) != 3 || h.Held[1] {
			t.Fatal("wrong bucket disclosure", h)
		}
		return h
	}
	if h := hold(); !h.Committed || !h.Held[0] || !h.Held[2] {
		t.Fatal(h)
	}
	lab.cmd(t, true, "place", "docs", "cache")
	if h := hold(); h.Committed || !h.Held[0] {
		t.Fatal("cache cannot promise to keep bytes", h)
	}
	get := func(proto protocol.ID, hash string, offset, length int64) (blobHeader, []byte) {
		t.Helper()
		var h blobHeader
		b := exchange(proto, map[string]any{"bucket": bucket.ID, "hash": hash, "offset": offset, "length": length}, &h)
		return h, b
	}
	for _, proto := range []protocol.ID{daemon.BlobProtocol, daemon.BlobRangeProtocol} {
		if h, b := get(proto, other.Blob, 0, 0); h.Found || len(b) != 0 {
			t.Fatal("served a hash from a different bucket")
		}
		if h, b := get(proto, empty.Blob, 0, 0); !h.Found || h.Size != 0 || len(b) != 0 {
			t.Fatal("empty content", h)
		}
	}
	if h, b := get(daemon.BlobProtocol, obj.Blob, 0, 0); !h.Found || !bytes.Equal(b, data) {
		t.Fatal("whole file mismatch")
	}
	root, err := verified.Root(obj.Blob)
	must(t, err)
	size := int64(len(data))
	for _, span := range [][2]int64{{16381, 7}, {size - 25, 100}, {80013, 0}, {0, 0}, {size, 1}, {0, -1}} {
		start, n := span[0], span[1]
		header, wire := get(daemon.BlobRangeProtocol, obj.Blob, start, n)
		if n < 0 {
			if header.Found || len(wire) != 0 {
				t.Fatal("negative range")
			}
			continue
		}
		if !header.Found || header.Size != size {
			t.Fatal(span, header)
		}
		if n == 0 || n > size-start {
			n = size - start
		}
		if n == 0 {
			if len(wire) != 0 {
				t.Fatal("data past end")
			}
			continue
		}
		var decoded bytes.Buffer
		proof := bytes.NewReader(wire)
		must(t, verified.Decode(&decoded, proof, root, size, start, n))
		if !bytes.Equal(decoded.Bytes(), data[start:start+n]) || proof.Len() != 0 {
			t.Fatal("range mismatch", span)
		}
		if n == 7 && len(wire) > 3*verified.GroupSize {
			t.Fatal("overfetched sparse range", len(wire))
		}
		wire[len(wire)-1] ^= 1
		if err := verified.Decode(io.Discard, bytes.NewReader(wire), root, size, start, n); err == nil {
			t.Fatal("damaged proof accepted")
		}
	}

	// Change a cached parent while keeping its length and size header valid.
	// Metadata can select the cache, but it cannot authenticate the range.
	tree := filepath.Join(lab.root, "store", "vault", "outboard", obj.Blob)
	cached, err := os.ReadFile(tree)
	must(t, err)
	cached[8] ^= 1
	must(t, os.WriteFile(tree, cached, 0600))
	h, wire := get(daemon.BlobRangeProtocol, obj.Blob, 0, 7)
	if !h.Found || len(wire) == 0 {
		t.Fatal("missing cached range")
	}
	var decoded bytes.Buffer
	if err := verified.Decode(&decoded, bytes.NewReader(wire), root, size, 0, 7); err == nil || decoded.Len() != 0 {
		t.Fatal("corrupt cached proof released data")
	}
	must(t, os.Remove(tree))
	_, wire = get(daemon.BlobRangeProtocol, obj.Blob, 0, 7)
	must(t, verified.Decode(&decoded, bytes.NewReader(wire), root, size, 0, 7))
	if !bytes.Equal(decoded.Bytes(), data[:7]) {
		t.Fatal("rebuilt proof returned different data")
	}

	// A retained historical version may count for a hold, but cannot
	// be fetched as a current head.
	_, err = lab.api.Replace("docs", obj.ID, strings.NewReader("new"))
	must(t, err)
	if !hold().Held[0] {
		t.Fatal("forgot retained version")
	}
	if h, b := get(daemon.BlobRangeProtocol, obj.Blob, 0, 1); h.Found || len(b) != 0 {
		t.Fatal("served superseded head")
	}
	// Reclaim the superseded file, including the matching proof cache.
	status, err := lab.api.Status()
	must(t, err)
	_, err = os.Stat(tree)
	must(t, err)
	old := time.Now().Add(-2 * time.Hour)
	must(t, os.Chtimes(filepath.Join(status.Storage, obj.Blob), old, old))
	lab.cmd(t, true, "policy", "docs", "set", "version_days=off")
	report, err := lab.api.Reclaim(false)
	must(t, err)
	if _, err := os.Stat(tree); !os.IsNotExist(err) || report.Blobs != 1 || hold().Held[0] {
		t.Fatal("proof or hold survived reclaim", err, report)
	}

	// A cold request must verify the content before publishing a tree.
	bad, err := lab.api.Put("docs", "bad", strings.NewReader("bytes"), nil)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(status.Storage, bad.Blob), []byte("other"), 0600))
	if h, b := get(daemon.BlobRangeProtocol, bad.Blob, 0, 0); h.Found || len(b) != 0 {
		t.Fatal("built tree from damaged file")
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(tree), bad.Blob)); !os.IsNotExist(err) {
		t.Fatal("cached bad tree", err)
	}

	native(t, true, "circle", "renew", "--state", lab.root, "--passphrase-file", lab.pass, id, "--scope", "mesh", "--out", path+".renewed")
	deadline := time.Now().Add(5 * time.Second)
	for hold().Held[2] {
		if time.Now().After(deadline) {
			t.Fatal("permission withdrawal missed")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if h, _ := get(daemon.BlobProtocol, empty.Blob, 0, 0); h.Found {
		t.Fatal("access after withdrawal")
	}
	if catalogSize() != 0 || placements() != 0 {
		t.Fatal("catalog exposed to a mesh-only peer")
	}
}
