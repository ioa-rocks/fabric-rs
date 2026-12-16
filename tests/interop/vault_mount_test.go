package interop

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"ioa.rocks/fabric/vault/daemon"
)

func mountPoint(t *testing.T) string {
	t.Helper()
	if _, err := os.Stat("/dev/fuse"); err != nil {
		if os.Getenv("FABRIC_REQUIRE_FUSE") != "" {
			t.Fatal(err)
		}
		t.Skip("requires /dev/fuse")
	}
	dir := filepath.Join(t.TempDir(), "mnt")
	t.Cleanup(func() {
		if mounted(dir) {
			_ = exec.Command("fusermount3", "-u", dir).Run()
			t.Error("test left a mount behind", dir)
		}
	})
	return dir
}

func mounted(dir string) bool {
	var stat syscall.Statfs_t
	return syscall.Statfs(dir, &stat) == nil && stat.Type == 0x65735546
}

func TestVaultMountRead(t *testing.T) {
	dir := mountPoint(t)
	lab := newVault(t)
	lab.cmd(t, true, "create", "docs")
	lab.cmd(t, false, "mount", "docs", dir)
	stop := lab.start(t)
	api := lab.api
	obj, err := api.Put("docs", "notes/readme", strings.NewReader("hello"), nil)
	must(t, err)
	_, err = api.PutEntry("docs", "link", "symlink", "notes/readme", 0)
	must(t, err)
	_, err = api.PutEntry("docs", "escape", "symlink", "../outside", 0)
	must(t, err)
	must(t, api.Sub("docs", "none"))
	if _, err = api.AddMount(dir, "docs", true); err == nil {
		t.Fatal("writable mount on none")
	}
	m, err := api.AddMount(dir, "docs", false)
	must(t, err)
	if !m.Mounted || m.Dir != dir || m.Write || !mounted(dir) {
		t.Fatal(m)
	}
	path := filepath.Join(dir, "notes", "readme")
	awaitFile(t, path, []byte("hello"))
	awaitFile(t, filepath.Join(dir, "link"), []byte("hello"))
	if _, err = os.Lstat(filepath.Join(dir, "escape")); !os.IsNotExist(err) {
		t.Fatal("unsafe link", err)
	}
	if err = os.WriteFile(path, []byte("denied"), 0600); err == nil {
		t.Fatal("read-only write")
	}
	before, err := os.Stat(path)
	must(t, err)
	must(t, api.Sub("docs", "cache"))
	_, err = api.Replace("docs", obj.ID, strings.NewReader("hello again"))
	must(t, err)
	awaitVault(t, "remote size and mtime", func() bool {
		stat, err := os.Stat(path)
		return err == nil && stat.Size() == 11 && stat.ModTime().After(before.ModTime())
	})
	awaitFile(t, path, []byte("hello again"))
	status, err := api.Status()
	must(t, err)
	if len(status.Mounts) != 1 || !status.Mounts[0].Mounted || len(placementInfo(t, lab, "docs").Mounts) != 1 {
		t.Fatal(status)
	}
	stop()
	awaitVault(t, "shutdown unmount", func() bool { return !mounted(dir) })
	lab.start(t)
	awaitFile(t, path, []byte("hello again"))
	must(t, api.RemoveMount(dir))
	if mounted(dir) {
		t.Fatal("mount remained after remove")
	}
	if err = api.RemoveMount(dir); err == nil {
		t.Fatal("forgotten declaration")
	}
}

func TestVaultMountWrite(t *testing.T) {
	dir := mountPoint(t)
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	lab.cmd(t, true, "mount", "docs", dir, "--write")
	api := lab.api
	var mounts []daemon.MountInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "mount")), &mounts))
	if len(mounts) != 1 || !mounts[0].Mounted || !mounts[0].Write {
		t.Fatal(mounts)
	}
	if err := api.Sub("docs", "none"); err == nil {
		t.Fatal("enabled none under writable mount")
	}
	sub := filepath.Join(dir, "sub")
	must(t, os.Mkdir(sub, 0700))
	path := filepath.Join(sub, "x")
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0600)
	must(t, err)
	dup, err := syscall.Dup(int(f.Fd()))
	must(t, err)
	must(t, f.Close())
	list, err := api.List("docs", nil)
	must(t, err)
	if len(list) != 1 || list[0].Kind != "dir" {
		t.Fatal("published on first flush", list)
	}
	f = os.NewFile(uintptr(dup), "dup")
	_, err = f.WriteString("written")
	must(t, err)
	must(t, f.Sync())
	read, err := api.Get("docs", "sub/x")
	must(t, err)
	checkBody(t, read, []byte("written"))
	_, err = f.WriteString(" again")
	must(t, err)
	must(t, f.Close())
	awaitFile(t, path, []byte("written again"))
	f, err = os.OpenFile(path, os.O_RDWR, 0600)
	must(t, err)
	_, err = f.WriteAt([]byte("W"), 0)
	must(t, err)
	must(t, f.Truncate(7))
	must(t, f.Close())
	awaitFile(t, path, []byte("Written"))
	must(t, os.Chmod(path, 0700))
	when := time.Unix(1712345678, 123456789)
	must(t, os.Chtimes(path, when, when))
	must(t, os.Symlink("x", filepath.Join(sub, "link")))
	if err = os.Symlink("../../outside", filepath.Join(sub, "escape")); err == nil {
		t.Fatal("escaping link")
	}
	must(t, os.Rename(sub, filepath.Join(dir, "moved")))
	path = filepath.Join(dir, "moved", "x")
	awaitFile(t, filepath.Join(dir, "moved/link"), []byte("Written"))
	stat, err := os.Stat(path)
	must(t, err)
	if stat.Mode()&0100 == 0 || !stat.ModTime().Equal(when) {
		t.Fatal(stat)
	}
	list, err = api.List("docs", nil)
	must(t, err)
	var id string
	for _, o := range list {
		if o.Name == "moved/x" {
			id = o.ID
		}
	}
	if id == "" {
		t.Fatal(list)
	}
	tmp := filepath.Join(dir, "new")
	must(t, os.WriteFile(tmp, []byte("replacement"), 0600))
	must(t, os.Rename(tmp, path))
	read, err = api.Get("docs", id)
	must(t, err)
	checkBody(t, read, []byte("replacement"))
	versions, err := api.Versions("docs", id)
	must(t, err)
	if len(versions) == 0 {
		t.Fatal("lost version")
	}
	stop()
	awaitVault(t, "write shutdown", func() bool { return !mounted(dir) })
	lab.cmd(t, false, "place", "docs", "none")
	lab.start(t)
	awaitFile(t, path, []byte("replacement"))
	must(t, os.Remove(path))
	must(t, os.Remove(filepath.Join(dir, "moved/link")))
	must(t, os.Remove(filepath.Join(dir, "moved")))
	lab.cmd(t, true, "unmount", dir)
	if mounted(dir) {
		t.Fatal("still mounted")
	}
	must(t, api.Sub("docs", "none"))
}

func TestVaultMountGo(t *testing.T) {
	dir := mountPoint(t)
	owner, leaf, b, _ := downloadPair(t)
	data := vaultData(t, 5*mib+77)
	obj, err := leaf.api.Put(b.ID, "large", bytes.NewReader(data), nil)
	must(t, err)
	awaitObject(t, owner, b.ID, obj)
	_, err = owner.api.AddMount(dir, b.ID, true)
	must(t, err)
	status, err := owner.api.Status()
	must(t, err)
	whole := filepath.Join(status.Storage, obj.Blob)
	f, err := os.Open(filepath.Join(dir, "large"))
	must(t, err)
	if _, err = os.Stat(whole); !os.IsNotExist(err) {
		t.Fatal("eager download", err)
	}
	got := make([]byte, 66)
	_, err = f.ReadAt(got, 2*mib-22)
	must(t, err)
	if !bytes.Equal(got, data[2*mib-22:2*mib+44]) {
		t.Fatal("wrong range")
	}
	must(t, f.Close())
	if _, err = os.Stat(whole); !os.IsNotExist(err) {
		t.Fatal("whole file for one range", err)
	}
	must(t, os.WriteFile(filepath.Join(dir, "answer"), []byte("from mount"), 0600))
	awaitVault(t, "Go sees mounted write", func() bool {
		list, err := leaf.api.List(b.ID, nil)
		return err == nil && len(list) == 2
	})
	read, err := leaf.api.Get(b.ID, "answer")
	must(t, err)
	checkBody(t, read, []byte("from mount"))
	must(t, owner.api.RemoveMount(dir))
}

func TestVaultMountRecovery(t *testing.T) {
	dir := mountPoint(t)
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	api := lab.api
	_, err := api.Put("docs", "hello", strings.NewReader("present"), nil)
	must(t, err)
	if _, err = api.AddMount(lab.root, "docs", false); err == nil {
		t.Fatal("accepted private state")
	}
	busy := t.TempDir()
	must(t, os.WriteFile(filepath.Join(busy, "file"), []byte("keep"), 0600))
	if _, err = api.AddMount(busy, "docs", false); err == nil {
		t.Fatal("accepted nonempty directory")
	}
	list, err := api.Mounts()
	must(t, err)
	if len(list) != 0 {
		t.Fatal(list)
	}
	_, err = api.AddMount(dir, "docs", false)
	must(t, err)
	path := filepath.Join(dir, "hello")
	awaitFile(t, path, []byte("present"))
	alias := filepath.Join(t.TempDir(), "alias")
	must(t, os.Symlink(dir, alias))
	lab.cmd(t, false, "place", "docs", "cache", "--at", filepath.Join(alias, "store"))
	lab.cmd(t, false, "place", "docs", "folder", filepath.Join(dir, "copy"))
	lab.cmd(t, false, "project", "docs", filepath.Join(alias, "snapshot"))
	if _, err = api.AddMount(filepath.Join(dir, "nest"), "docs", false); err == nil {
		t.Fatal("nested mount")
	}
	must(t, exec.Command("fusermount3", "-u", dir).Run())
	awaitFile(t, path, []byte("present"))
	stop()
	awaitVault(t, "recovered mount released", func() bool { return !mounted(dir) })
	// User data placed there during downtime must remain visible.
	must(t, os.WriteFile(filepath.Join(dir, "private"), []byte("untouched"), 0600))
	lab.start(t)
	awaitVault(t, "blocked restart reported", func() bool {
		list, err := api.Mounts()
		return err == nil && len(list) == 1 && !list[0].Mounted && list[0].Error != ""
	})
	awaitFile(t, filepath.Join(dir, "private"), []byte("untouched"))
	must(t, api.RemoveMount(dir))
}

func TestVaultMountRefusal(t *testing.T) {
	dir := mountPoint(t)
	lab := newVault(t)
	lab.start(t)
	lab.cmd(t, true, "create", "docs")
	api := lab.api
	obj, err := api.Put("docs", "notes", strings.NewReader("first"), nil)
	must(t, err)
	_, err = api.AddMount(dir, "docs", true)
	must(t, err)
	path := filepath.Join(dir, "notes")
	reader, err := os.Open(path)
	must(t, err)
	got := make([]byte, 2)
	_, err = reader.Read(got)
	must(t, err)
	if string(got) != "fi" {
		t.Fatal(got)
	}
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0600)
	must(t, err)
	_, err = writer.WriteString("local edit")
	must(t, err)
	_, err = api.Replace("docs", obj.ID, strings.NewReader("second"))
	must(t, err)
	if _, err = reader.Read(got); err == nil {
		t.Fatal("spliced two heads", got)
	}
	must(t, reader.Close())
	if err = writer.Close(); err == nil {
		t.Fatal("close succeeded after parallel update")
	}
	awaitFile(t, path, []byte("second"))
	kept, err := filepath.Glob(filepath.Join(lab.root, "store/vault/mount/unpublished/notes-*"))
	must(t, err)
	if len(kept) != 1 {
		t.Fatal(kept)
	}
	awaitFile(t, kept[0], []byte("local edit"))
	// A reader already holding an open descriptor also loses access.
	reader, err = os.Open(path)
	must(t, err)
	did := native(t, true, "device", "--state", lab.root)
	native(t, true, "circle", "renew", "--state", lab.root, "--passphrase-file", lab.pass, did, "--scope", "mesh", "--out", filepath.Join(t.TempDir(), "mesh.bundle"))
	awaitVault(t, "mount scope withdrawn", func() bool { bs, err := api.Buckets(); return err == nil && len(bs) == 0 })
	if _, err = reader.Read(got); err == nil {
		t.Fatal("read after scope withdrawal")
	}
	must(t, reader.Close())
	if err = os.WriteFile(path, []byte("blocked"), 0600); err == nil {
		t.Fatal("write after scope withdrawal")
	}
	must(t, api.RemoveMount(dir))
}

func TestVaultMountConflict(t *testing.T) {
	dir := mountPoint(t)
	lab, leaf, b := vaultPair(t)
	obj, err := lab.api.Put(b.ID, "doc.txt", strings.NewReader("initial"), nil)
	must(t, err)
	stop := leaf.start(t)
	awaitObject(t, leaf, b.ID, obj)
	must(t, leaf.api.Sub(b.ID, "cache"))
	stop()
	file := filepath.Join(t.TempDir(), "file")
	must(t, os.WriteFile(file, []byte("leaf version"), 0600))
	leaf.cmd(t, true, "replace", "docs", obj.ID, file)
	_, err = lab.api.Replace(b.ID, obj.ID, strings.NewReader("owner version"))
	must(t, err)
	_, err = lab.api.AddMount(dir, b.ID, true)
	must(t, err)
	leaf.start(t)
	var copyPath string
	awaitVault(t, "both versions through FUSE", func() bool {
		c, err := lab.api.Conflicts(b.ID)
		if err != nil || len(c) != 1 {
			return false
		}
		copyPath = filepath.Join(dir, c[0].Copy.Name)
		first, _ := os.ReadFile(filepath.Join(dir, "doc.txt"))
		other, _ := os.ReadFile(copyPath)
		return string(first) == "leaf version" && string(other) == "owner version" || string(first) == "owner version" && string(other) == "leaf version"
	})
	if err = os.WriteFile(copyPath, []byte("refuse"), 0600); err == nil {
		t.Fatal("wrote secondary revision")
	}
	must(t, os.Remove(copyPath))
	awaitVault(t, "remote resolution", func() bool { c, err := leaf.api.Conflicts(b.ID); return err == nil && len(c) == 0 })
	must(t, lab.api.RemoveMount(dir))
}

func TestVaultMountTwoWriters(t *testing.T) {
	left, right := mountPoint(t), mountPoint(t)
	owner, leaf, b := vaultPair(t)
	leaf.start(t)
	awaitVault(t, "leaf catalog", func() bool { list, err := leaf.api.Buckets(); return err == nil && len(list) == 1 })
	must(t, leaf.api.Sub(b.ID, "cache"))
	_, err := owner.api.AddMount(left, b.ID, true)
	must(t, err)
	_, err = leaf.api.AddMount(right, b.ID, true)
	must(t, err)
	must(t, os.Mkdir(filepath.Join(left, "empty"), 0700))
	src := filepath.Join(left, "run")
	must(t, os.WriteFile(src, []byte("original"), 0700))
	when := time.Unix(1732222222, 987654321)
	must(t, os.Chtimes(src, when, when))
	must(t, os.Symlink("run", filepath.Join(left, "link")))
	awaitFile(t, filepath.Join(right, "link"), []byte("original"))
	target := filepath.Join(right, "run")
	awaitVault(t, "remote executable and mtime", func() bool {
		s, err := os.Stat(target)
		return err == nil && s.Mode()&0100 != 0 && s.ModTime().Equal(when)
	})
	must(t, os.Rename(target, filepath.Join(right, "empty", "next")))
	moved := filepath.Join(left, "empty", "next")
	awaitFile(t, moved, []byte("original"))
	must(t, os.WriteFile(filepath.Join(right, "empty", "next"), []byte("edited"), 0600))
	awaitFile(t, moved, []byte("edited"))
	must(t, os.Remove(moved))
	awaitVault(t, "remote empty directory", func() bool {
		list, err := os.ReadDir(filepath.Join(right, "empty"))
		return err == nil && len(list) == 0
	})
	must(t, leaf.api.RemoveMount(right))
	must(t, owner.api.RemoveMount(left))
}
