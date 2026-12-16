package interop

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/network"
	"ioa.rocks/fabric/vault/daemon"
)

func cacheState(t *testing.T, lab vaultLab, bucket string, keep, bytes int64, unconfirmed, held int) {
	t.Helper()
	var last daemon.BucketInfo
	t.Cleanup(func() {
		if t.Failed() {
			t.Log("last cache state", last)
		}
	})
	awaitVault(t, "cache accounting", func() bool {
		rows, err := lab.api.Buckets()
		if err != nil {
			return false
		}
		for _, b := range rows {
			if b.ID == bucket {
				last = b
				return b.Keep == keep && b.CacheBytes == bytes && b.CacheUnconfirmed == unconfirmed && b.Held == held
			}
		}
		return false
	})
}

func TestVaultCacheGo(t *testing.T) {
	owner, leaf, b, _ := downloadPair(t)
	var objects []daemon.ObjectInfo
	var data [][]byte
	for _, name := range []string{"first", "second", "third"} {
		raw := vaultData(t, mib)
		obj, err := owner.api.Put(b.ID, name, bytes.NewReader(raw), nil)
		must(t, err)
		objects = append(objects, obj)
		data = append(data, raw)
		// Separate arrival times on filesystems with coarse timestamps.
		time.Sleep(20 * time.Millisecond)
	}
	for i, obj := range objects {
		awaitObject(t, leaf, b.ID, obj)
		r, err := leaf.api.Get(b.ID, obj.ID)
		must(t, err)
		checkBody(t, r, data[i])
	}
	status, err := owner.api.Status()
	must(t, err)
	path := func(i int) string { return filepath.Join(status.Storage, objects[i].Blob) }
	// Go holds all three files as a cache. This never authorizes a drop.
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "1.5MiB")
	cacheState(t, owner, b.ID, 3*mib/2, 3*mib, 3, 3)
	owner.cmd(t, false, "place", "docs", "full", "--keep", "1M")
	bad := int64(-1)
	if owner.api.Place(b.ID, "cache", nil, &bad) == nil {
		t.Fatal("accepted negative budget")
	}
	// Once Go commits to full, drop the oldest unread arrival first. Serving
	// content to Go must not count as a local read.
	must(t, leaf.api.Sub(b.ID, "full"))
	keep := int64(2 * mib)
	must(t, owner.api.Place(b.ID, "cache", nil, &keep))
	cacheState(t, owner, b.ID, keep, keep, 0, 2)
	for _, p := range []string{path(0), filepath.Join(filepath.Dir(status.Storage), "outboard", objects[0].Blob)} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatal("not evicted", p, err)
		}
	}
	// A local read of the older remaining file protects it over the newer.
	r, err := owner.api.Get(b.ID, objects[1].ID)
	must(t, err)
	checkBody(t, r, data[1])
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "1M")
	cacheState(t, owner, b.ID, mib, mib, 0, 1)
	awaitFile(t, path(1), data[1])
	r, err = owner.api.Get(b.ID, objects[0].ID)
	must(t, err)
	checkBody(t, r, data[0])
	cacheState(t, owner, b.ID, mib, 2*mib, 0, 2)
	must(t, owner.api.Sub(b.ID, "cache"))
	cacheState(t, owner, b.ID, mib, 2*mib, 0, 2)
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "none")
	cacheState(t, owner, b.ID, 0, 0, 0, 2)
}

func TestVaultCacheRecheck(t *testing.T) {
	owner, leaf, b, fd := downloadPair(t)
	data := vaultData(t, mib)
	obj, err := owner.api.Put(b.ID, "shared", bytes.NewReader(data), nil)
	must(t, err)
	other, err := owner.api.Put(b.ID, "other", bytes.NewReader(vaultData(t, mib)), nil)
	must(t, err)
	must(t, leaf.api.Sub(b.ID, "full"))
	awaitVault(t, "Go full replica", func() bool {
		rows, err := leaf.api.Buckets()
		return err == nil && len(rows) > 0 && rows[0].Held == 2
	})
	owner.cmd(t, true, "create", "protected")
	_, err = owner.api.Put("protected", "shared", bytes.NewReader(data), nil)
	must(t, err)
	must(t, owner.api.Sub("protected", "none"))
	// Change only the placement during the request. The inode stays
	// unchanged, so only rechecking the other bucket protects the bytes.
	asked, release := make(chan struct{}, 8), make(chan struct{})
	fd.Host.SetStreamHandler(daemon.HoldProtocol, func(s network.Stream) {
		defer s.Close()
		var req struct {
			Hashes []string `cbor:"hashes"`
		}
		if cbor.NewDecoder(s).Decode(&req) != nil {
			return
		}
		held := make([]bool, len(req.Hashes))
		for i, h := range req.Hashes {
			held[i] = h == obj.Blob || h == other.Blob
		}
		select {
		case asked <- struct{}{}:
		default:
		}
		select {
		case <-release:
		case <-time.After(10 * time.Second):
			return
		}
		_ = cbor.NewEncoder(s).Encode(holding{Committed: true, Held: held})
	})
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "1")
	select {
	case <-asked:
	case <-time.After(5 * time.Second):
		t.Fatal("no live query")
	}
	must(t, owner.api.Sub("protected", "full"))
	close(release)
	cacheState(t, owner, b.ID, 1, 0, 0, 1)
	status, err := owner.api.Status()
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, obj.Blob), data)
	must(t, owner.api.Sub("protected", "none"))
	cacheState(t, owner, b.ID, 1, 0, 0, 0)
}

func TestVaultCacheRust(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	raw := vaultData(t, 192*1024)
	obj, err := owner.api.Put(b.ID, "file", bytes.NewReader(raw), nil)
	must(t, err)
	stop := leaf.start(t)
	awaitObject(t, leaf, b.ID, obj)
	must(t, leaf.api.Sub(b.ID, "full"))
	status, err := leaf.api.Status()
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, obj.Blob), raw)
	stop()
	leaf.cmd(t, true, "place", "docs", "cache", "--keep", "1K")
	leaf.start(t)
	cacheState(t, leaf, b.ID, 1024, 0, 0, 0)
	r, err := leaf.api.Get(b.ID, obj.ID)
	must(t, err)
	checkBody(t, r, raw)
	cacheState(t, leaf, b.ID, 1024, int64(len(raw)), 0, 1)
	must(t, leaf.api.Sub(b.ID, "full"))
	cacheState(t, leaf, b.ID, 0, 0, 0, 1)
}

func TestVaultCacheRefusal(t *testing.T) {
	owner, _, b, fd := downloadPair(t)
	raw := vaultData(t, 32*1024)
	obj, err := owner.api.Put(b.ID, "unique", bytes.NewReader(raw), nil)
	must(t, err)
	// An affirmative answer of the wrong length confirms nothing.
	fd.Host.SetStreamHandler(daemon.HoldProtocol, func(s network.Stream) {
		defer s.Close()
		var req map[string]any
		if cbor.NewDecoder(s).Decode(&req) == nil {
			_ = cbor.NewEncoder(s).Encode(holding{Committed: true, Held: []bool{true, true}})
		}
	})
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "1")
	cacheState(t, owner, b.ID, 1, int64(len(raw)), 1, 1)
	fd.Host.RemoveStreamHandler(daemon.HoldProtocol)
	owner.cmd(t, true, "place", "docs", "cache", "--keep", "2")
	cacheState(t, owner, b.ID, 2, int64(len(raw)), 1, 1)
	status, err := owner.api.Status()
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, obj.Blob), raw)
}
