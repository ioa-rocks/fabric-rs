package interop

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"ioa.rocks/fabric/vault/daemon"
)

func placementInfo(t *testing.T, lab vaultLab, bucket string) daemon.BucketInfo {
	t.Helper()
	var b daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "place", bucket)), &b))
	return b
}

func TestVaultRootLocal(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	lab.cmd(t, true, "policy", "docs", "set", "version_days=off")
	api := lab.api
	initial := placementInfo(t, lab, "docs")
	old, err := api.Put("docs", "old", strings.NewReader("default"), nil)
	must(t, err)
	root := filepath.Join(t.TempDir(), "disk")
	lab.cmd(t, false, "place", "docs", "cache", "--at", "relative")
	lab.cmd(t, true, "place", "docs", "cache", "--at", root)
	info := placementInfo(t, lab, "docs")
	if info.Root != root || info.Storage == root || !strings.HasPrefix(info.Storage, root+"/") {
		t.Fatal(info)
	}
	// A hash-looking file owned by the operator is outside the managed subtree.
	unrelated := filepath.Join(root, strings.Repeat("a", 64))
	must(t, os.WriteFile(unrelated, []byte("keep"), 0600))
	then := time.Now().Add(-2 * time.Hour)
	must(t, os.Chtimes(unrelated, then, then))
	data := vaultData(t, 131075)
	obj, err := api.Put("docs", "new", bytes.NewReader(data), nil)
	must(t, err)
	file := filepath.Join(info.Storage, obj.Blob)
	awaitFile(t, file, data)
	if _, err := os.Stat(filepath.Join(initial.Storage, obj.Blob)); !os.IsNotExist(err) {
		t.Fatal("rooted write reached default", err)
	}
	must(t, api.Sub("docs", "full"))
	if after := placementInfo(t, lab, "docs"); after.Root != root || after.Held != 2 {
		t.Fatal(after)
	}
	// Simulate an unmounted disk with the empty mount point still present.
	must(t, os.Rename(root, root+".away"))
	must(t, os.Mkdir(root, 0700))
	if _, err := api.Put("docs", "misplaced", strings.NewReader("lost"), nil); err == nil {
		t.Fatal("write to missing disk")
	}
	if _, err := api.Get("docs", obj.ID); err == nil {
		t.Fatal("read from detached disk")
	}
	r, err := api.Get("docs", old.ID)
	must(t, err)
	checkBody(t, r, []byte("default"))
	entries, err := os.ReadDir(root)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("recreated storage under empty mount point")
	}
	must(t, os.Remove(root))
	must(t, os.Rename(root+".away", root))
	stop()
	lab.cmd(t, true, "get", "docs", obj.ID, "-o", filepath.Join(t.TempDir(), "offline"))
	lab.start(t)
	must(t, os.WriteFile(file, []byte("broken"), 0600))
	scrub, err := api.Scrub("")
	must(t, err)
	if len(scrub.Corrupt) != 1 || scrub.Corrupt[0].Store != info.Storage {
		t.Fatal(scrub)
	}
	_, err = api.Replace("docs", obj.ID, bytes.NewReader(data))
	must(t, err)
	awaitFile(t, file, data)
	// Changing the placement never copies or erases files. Another
	// placement naming the same disk makes old content visible again.
	must(t, api.SubAt("docs", "cache", "default"))
	if after := placementInfo(t, lab, "docs"); after.Root != "" || after.Held != 1 {
		t.Fatal(after)
	}
	awaitFile(t, file, data)
	lab.cmd(t, true, "create", "other")
	must(t, api.SubAt("other", "cache", root))
	r, err = api.Get("docs", obj.ID)
	must(t, err)
	checkBody(t, r, data)
	must(t, api.Sub("other", "none"))
	if after := placementInfo(t, lab, "other"); after.Root != "" {
		t.Fatal(after)
	}
	must(t, api.SubAt("docs", "cache", root))
	must(t, os.Chtimes(file, then, then))
	_, err = api.Replace("docs", obj.ID, strings.NewReader("updated"))
	must(t, err)
	report, err := api.Reclaim(false)
	must(t, err)
	if report.Blobs != 1 {
		t.Fatal(report)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("old version survived", err)
	}
	awaitFile(t, unrelated, []byte("keep"))
}

func TestVaultRootPeer(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	raw := vaultData(t, 3*mib+17)
	obj, err := owner.api.Put(b.ID, "remote", bytes.NewReader(raw), nil)
	must(t, err)
	leaf.start(t)
	awaitObject(t, leaf, b.ID, obj)
	root := t.TempDir()
	must(t, leaf.api.SubAt(b.ID, "cache", root))
	disk := placementInfo(t, leaf, b.ID).Storage
	path := filepath.Join(disk, obj.Blob)
	r, err := leaf.api.GetRange(b.ID, obj.ID, "", 5, 22)
	must(t, err)
	checkBody(t, r, raw[5:27])
	awaitFile(t, filepath.Join(disk, "partial", obj.Blob), raw[:mib])
	must(t, leaf.api.Sub(b.ID, "full"))
	awaitFile(t, path, raw)
	status, err := leaf.api.Status()
	must(t, err)
	if _, err := os.Stat(filepath.Join(status.Storage, obj.Blob)); !os.IsNotExist(err) {
		t.Fatal("replication wrote to default", err)
	}
	// The initial holder can now recover from the external disk.
	status, err = owner.api.Status()
	must(t, err)
	original := filepath.Join(status.Storage, obj.Blob)
	must(t, os.WriteFile(original, []byte("broken"), 0600))
	_, err = owner.api.Scrub(b.ID)
	must(t, err)
	awaitFile(t, original, raw)
	// Auto-replicated content has not been read locally. Changing the budget
	// drops that copy while the recently read file stays.
	more := vaultData(t, mib)
	next, err := owner.api.Put(b.ID, "another", bytes.NewReader(more), nil)
	must(t, err)
	another := filepath.Join(disk, next.Blob)
	awaitFile(t, another, more)
	keep := int64(len(raw))
	must(t, leaf.api.Place(b.ID, "cache", nil, &keep))
	cacheState(t, leaf, b.ID, keep, keep, 0, 1)
	if _, err := os.Stat(another); !os.IsNotExist(err) {
		t.Fatal("custom cache retained unread file", err)
	}
	awaitFile(t, path, raw)
}

func TestVaultRootDuringUpload(t *testing.T) {
	lab := newVault(t)
	lab.start(t)
	lab.cmd(t, true, "create", "docs")
	root := t.TempDir()
	must(t, lab.api.SubAt("docs", "cache", root))
	path := placementInfo(t, lab, "docs").Storage
	input, output := io.Pipe()
	defer input.Close()
	defer output.Close()
	done := make(chan error, 1)
	go func() {
		_, err := lab.api.Put("docs", "interrupted", input, nil)
		done <- err
	}()
	_, err := output.Write(vaultData(t, 100000))
	must(t, err)
	awaitVault(t, "staged bytes", func() bool {
		entries, err := os.ReadDir(path)
		if err != nil {
			return false
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				return true
			}
		}
		return false
	})
	must(t, lab.api.SubAt("docs", "cache", "default"))
	must(t, output.Close())
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "storage root changed") {
			t.Fatal("unexpected upload result", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stalled upload")
	}
	if b := placementInfo(t, lab, "docs"); b.Objects != 0 {
		t.Fatal("upload published during root switch", b)
	}
	files, err := os.ReadDir(path)
	must(t, err)
	if len(files) != 0 {
		t.Fatal("staging file leaked", files)
	}
}

func TestVaultRootIsolation(t *testing.T) {
	root := t.TempDir()
	a, b := newVault(t), newVault(t)
	for _, lab := range []vaultLab{a, b} {
		lab.cmd(t, true, "create", "docs")
		lab.cmd(t, true, "place", "docs", "cache", "--at", root)
	}
	left := placementInfo(t, a, "docs")
	right := placementInfo(t, b, "docs")
	if left.Storage == right.Storage || left.Root != right.Root {
		t.Fatal(left, right)
	}
	// A directory named like a previously selected disk cannot be
	// redirected into a different workspace by a symlink.
	first, second := filepath.Dir(left.Storage), filepath.Dir(right.Storage)
	must(t, os.Rename(first, first+".saved"))
	must(t, os.Symlink(second, first))
	a.start(t)
	if _, err := a.api.Put("docs", "other", strings.NewReader("no"), nil); err == nil {
		t.Fatal("followed workspace symlink")
	}
	entries, err := os.ReadDir(right.Storage)
	must(t, err)
	if len(entries) != 0 {
		t.Fatal("wrote outside workspace", entries)
	}
}
