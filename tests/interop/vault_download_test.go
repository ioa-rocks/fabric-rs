package interop

import (
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/libp2p/go-libp2p/core/network"
	fabric "ioa.rocks/fabric/daemon"
	"ioa.rocks/fabric/vault/daemon"
	"ioa.rocks/fabric/vault/verified"
)

const mib = 1 << 20

func vaultData(t *testing.T, n int) []byte {
	t.Helper()
	data := make([]byte, n)
	_, err := rand.Read(data)
	must(t, err)
	return data
}

func awaitObject(t *testing.T, lab vaultLab, bucket string, obj daemon.ObjectInfo) {
	t.Helper()
	awaitVault(t, "remote metadata for "+obj.Name, func() bool {
		list, err := lab.api.List(bucket, nil)
		if err != nil {
			return false
		}
		for _, o := range list {
			if o.ID == obj.ID && o.Blob == obj.Blob {
				return true
			}
		}
		return false
	})
}

func awaitFile(t *testing.T, path string, data []byte) {
	t.Helper()
	awaitVault(t, "published content "+filepath.Base(path), func() bool {
		got, err := os.ReadFile(path)
		return err == nil && bytes.Equal(got, data)
	})
}

func TestVaultResume(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	data := vaultData(t, 7*mib+321)
	obj, err := owner.api.Put(b.ID, "movie", bytes.NewReader(data), nil)
	must(t, err)
	stop := leaf.start(t)
	awaitObject(t, leaf, b.ID, obj)
	status, err := leaf.api.Status()
	must(t, err)
	path := filepath.Join(status.Storage, obj.Blob)
	partial := filepath.Join(status.Storage, "partial", obj.Blob)
	read, err := leaf.api.GetRange(b.ID, obj.ID, "", 3*mib+5, 145)
	must(t, err)
	checkBody(t, read, data[3*mib+5:3*mib+150])
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("early publication", err)
	}
	stat, err := os.Stat(partial)
	must(t, err)
	if stat.Size() != 4*mib {
		t.Fatal("unexpected read-ahead", stat.Size())
	}
	stop()
	// With no daemon running only already checked groups are available.
	saved := filepath.Join(t.TempDir(), "range")
	leaf.cmd(t, true, "get", "docs", obj.ID, "--range", "3145733-3145877", "-o", saved)
	got, err := os.ReadFile(saved)
	must(t, err)
	if !bytes.Equal(got, data[3*mib+5:3*mib+150]) {
		t.Fatal("cached range did not survive restart")
	}
	leaf.cmd(t, false, "get", "docs", obj.ID, "--range", "0-30")
	wait, _ := nativeNode(t, leaf.root)
	wait("Authenticated desk ")
	// Finishing the download must bridge the hole around the middle window.
	read, err = leaf.api.Get(b.ID, obj.ID)
	must(t, err)
	checkBody(t, read, data)
	awaitFile(t, path, data)
	for _, name := range []string{partial, partial + ".map"} {
		if _, err := os.Stat(name); !os.IsNotExist(err) {
			t.Fatal("partial remained after publication", err)
		}
	}
	// Enabling full while connected should also bring in existing missing
	// content, as well as files created after the placement change.
	more := vaultData(t, 2*mib+9)
	second, err := owner.api.Put(b.ID, "second", bytes.NewReader(more), nil)
	must(t, err)
	awaitObject(t, leaf, b.ID, second)
	must(t, leaf.api.Sub(b.ID, "full"))
	secondPath := filepath.Join(status.Storage, second.Blob)
	awaitFile(t, secondPath, more)
	empty, err := owner.api.Put(b.ID, "empty", bytes.NewReader(nil), nil)
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, empty.Blob), nil)
	// The normal repair path reuses the verified downloader.
	must(t, os.WriteFile(secondPath, []byte("damaged"), 0600))
	result, err := leaf.api.Scrub(b.ID)
	must(t, err)
	if len(result.Corrupt) != 1 {
		t.Fatal(result)
	}
	awaitFile(t, secondPath, more)
	awaitVault(t, "quarantine cleanup", func() bool {
		_, err := os.Stat(filepath.Join(status.Storage, "corrupt", second.Blob))
		return os.IsNotExist(err)
	})
}

func downloadPair(t *testing.T) (vaultLab, vaultLab, daemon.BucketInfo, *fabric.Daemon) {
	t.Helper()
	owner, leaf, b := vaultPair(t)
	must(t, owner.api.Sub(b.ID, "cache"))
	fd := goVault(t, owner, &leaf, b)
	awaitVault(t, "Go adoption", func() bool {
		rows, err := leaf.api.Buckets()
		return err == nil && len(rows) == 1
	})
	must(t, leaf.api.Sub(b.ID, "cache"))
	return owner, leaf, b, fd
}
func TestVaultFetchGo(t *testing.T) {
	owner, leaf, b, _ := downloadPair(t)
	data := vaultData(t, 4*mib+735)
	obj, err := leaf.api.Put(b.ID, "from-go", bytes.NewReader(data), nil)
	must(t, err)
	awaitObject(t, owner, b.ID, obj)
	read, err := owner.api.GetRange(b.ID, obj.ID, "", 2*mib-3, 8)
	must(t, err)
	checkBody(t, read, data[2*mib-3:2*mib+5])
	read, err = owner.api.GetRange(b.ID, obj.ID, "", int64(len(data)-76), -1)
	must(t, err)
	checkBody(t, read, data[len(data)-76:])
	read, err = owner.api.Get(b.ID, obj.ID)
	must(t, err)
	checkBody(t, read, data)
	status, err := owner.api.Status()
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, obj.Blob), data)
}

// Serve intentionally incomplete responses on a real authenticated Go link.
func sendBlob(size int64, payload []byte, offsets chan<- int64) network.StreamHandler {
	return func(s network.Stream) {
		defer s.Close()
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		var request struct {
			Offset int64 `cbor:"offset"`
		}
		if cbor.NewDecoder(s).Decode(&request) != nil {
			return
		}
		if offsets != nil {
			offsets <- request.Offset
		}
		if cbor.NewEncoder(s).Encode(blobHeader{Found: true, Size: size}) == nil {
			_, _ = s.Write(payload)
		}
	}
}

func refusedBlob(t *testing.T, lab vaultLab, obj daemon.ObjectInfo) {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "output")
	lab.cmd(t, false, "get", "docs", obj.ID, "-o", dest)
	status, err := lab.api.Status()
	must(t, err)
	for _, path := range []string{dest, filepath.Join(status.Storage, obj.Blob)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("failed download published %s (%v)", path, err)
		}
	}
}

func TestVaultRejectProof(t *testing.T) {
	owner, leaf, b, fd := downloadPair(t)
	data := vaultData(t, 10*verified.GroupSize+13)
	size := int64(len(data))
	obj, err := leaf.api.Put(b.ID, "proof", bytes.NewReader(data), nil)
	must(t, err)
	awaitObject(t, owner, b.ID, obj)
	boards, err := verified.OpenOutboards(t.TempDir())
	must(t, err)
	tree, err := boards.Open(obj.Blob, bytes.NewReader(data), size)
	must(t, err)
	defer tree.Close()
	proof := func(start int64) []byte {
		var wire bytes.Buffer
		must(t, verified.Extract(&wire, bytes.NewReader(data), tree, size, start, size-start))
		return wire.Bytes()
	}
	bad := proof(0)
	bad[8] ^= 1
	for _, handler := range []network.StreamHandler{sendBlob(0, nil, nil), sendBlob(size+1, nil, nil), sendBlob(size, bad, nil)} {
		fd.Host.SetStreamHandler(daemon.BlobRangeProtocol, handler)
		refusedBlob(t, owner, obj)
	}
	// A cut in the second group leaves exactly one verified group.
	fd.Host.SetStreamHandler(daemon.BlobRangeProtocol, sendBlob(size, proof(0)[:verified.GroupSize+1024], nil))
	read, err := owner.api.GetRange(b.ID, obj.ID, "", 1, 12)
	must(t, err)
	checkBody(t, read, data[1:13])
	status, err := owner.api.Status()
	must(t, err)
	partial := filepath.Join(status.Storage, "partial", obj.Blob)
	checked, err := os.ReadFile(partial)
	must(t, err)
	if !bytes.Equal(checked, data[:verified.GroupSize]) {
		t.Fatal("invalid partial prefix")
	}
	// Simulate damage between reads. A final rehash must prevent publication.
	checked[0] ^= 1
	must(t, os.WriteFile(partial, checked, 0600))
	offsets := make(chan int64, 4)
	fd.Host.SetStreamHandler(daemon.BlobRangeProtocol, sendBlob(size, proof(verified.GroupSize), offsets))
	refusedBlob(t, owner, obj)
	select {
	case offset := <-offsets:
		if offset != verified.GroupSize {
			t.Fatal("unexpected resume offset", offset)
		}
	default:
		t.Fatal("no resume request")
	}
	if _, err := os.Stat(partial); !os.IsNotExist(err) {
		t.Fatal("damaged prefix was retained", err)
	}
	fd.Host.SetStreamHandler(daemon.BlobRangeProtocol, sendBlob(size, proof(0), nil))
	read, err = owner.api.Get(b.ID, obj.ID)
	must(t, err)
	checkBody(t, read, data)
}

func TestVaultFallback(t *testing.T) {
	owner, leaf, b, fd := downloadPair(t)
	data := vaultData(t, mib+137)
	obj, err := leaf.api.Put(b.ID, "whole", bytes.NewReader(data), nil)
	must(t, err)
	awaitObject(t, owner, b.ID, obj)
	fd.Host.RemoveStreamHandler(daemon.BlobRangeProtocol)
	for _, bad := range [][]byte{data[:5000], vaultData(t, len(data))} {
		fd.Host.SetStreamHandler(daemon.BlobProtocol, sendBlob(int64(len(data)), bad, nil))
		refusedBlob(t, owner, obj)
	}
	fd.Host.SetStreamHandler(daemon.BlobProtocol, sendBlob(int64(len(data)), data, nil))
	read, err := owner.api.GetRange(b.ID, obj.ID, "", 23, 50)
	must(t, err)
	checkBody(t, read, data[23:73])
	status, err := owner.api.Status()
	must(t, err)
	awaitFile(t, filepath.Join(status.Storage, obj.Blob), data)
}
