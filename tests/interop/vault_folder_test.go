package interop

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestVaultFolderLocal(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	lab.cmd(t, true, "policy", "docs", "set", "ignore=*.log")
	api := lab.api
	dir := t.TempDir()
	path := filepath.Join(dir, "script")
	must(t, os.WriteFile(path, []byte("first"), 0700))
	must(t, os.Symlink("script", filepath.Join(dir, "link")))
	must(t, os.Mkdir(filepath.Join(dir, "empty"), 0700))
	must(t, os.MkdirAll(filepath.Join(dir, "repo", ".git"), 0700))
	must(t, os.WriteFile(filepath.Join(dir, "repo", "hidden"), []byte("private"), 0600))
	must(t, os.WriteFile(filepath.Join(dir, "trace.log"), []byte("private"), 0600))
	_, err := api.Put("docs", "remote", strings.NewReader("initial"), nil)
	must(t, err)
	lab.cmd(t, false, "place", "docs", "folder", dir, "--at", dir)
	lab.cmd(t, false, "place", "docs", "folder", lab.root)
	lab.cmd(t, true, "place", "docs", "folder", dir)
	info := placementInfo(t, lab, "docs")
	if info.Folder != dir || info.Storage != dir || info.Sub != "full" || info.Objects != 4 {
		t.Fatal(info)
	}
	folders, err := api.Folders()
	must(t, err)
	if len(folders) != 1 || folders[0].Files != 4 || folders[0].Ignored != 1 || folders[0].Excluded != 1 || folders[0].PendingUp != 2 || !folders[0].Available || !folders[0].Open {
		t.Fatal(folders)
	}
	awaitFile(t, filepath.Join(dir, "remote"), []byte("initial"))
	_, err = api.Rename("docs", "remote", "nest/new")
	must(t, err)
	lab.cmd(t, true, "place", "docs", "--rescan")
	awaitFile(t, filepath.Join(dir, "nest/new"), []byte("initial"))
	if _, err = os.Stat(filepath.Join(dir, "remote")); !os.IsNotExist(err) {
		t.Fatal("old name remains", err)
	}
	_, err = api.Replace("docs", "nest/new", strings.NewReader("update"))
	must(t, err)
	must(t, api.RescanFolder(dir))
	awaitFile(t, filepath.Join(dir, "nest/new"), []byte("update"))
	// The missing drive leaves an empty mount point behind, including on restart.
	stop()
	must(t, os.Rename(dir, dir+".away"))
	must(t, os.Mkdir(dir, 0700))
	lab.start(t)
	if err = api.RescanFolder(dir); err == nil {
		t.Fatal("accepted missing marker")
	}
	folders, err = api.Folders()
	must(t, err)
	if len(folders) != 1 || folders[0].Available || folders[0].Error == "" {
		t.Fatal(folders)
	}
	entries, err := os.ReadDir(dir)
	must(t, err)
	if len(entries) != 0 || placementInfo(t, lab, "docs").Objects != 4 {
		t.Fatal(entries)
	}
	must(t, os.Remove(dir))
	must(t, os.Rename(dir+".away", dir))
	must(t, api.RescanFolder(dir))
	// Same inode, size and mtime. Scrub must report damage without rewriting it.
	stat, err := os.Stat(path)
	must(t, err)
	must(t, os.WriteFile(path, []byte("wrong"), 0700))
	must(t, os.Chtimes(path, stat.ModTime(), stat.ModTime()))
	must(t, api.RescanFolder(dir))
	report, err := api.Scrub("")
	must(t, err)
	if len(report.Folders) != 1 || report.Folders[0].Dir != dir || strings.Join(report.Folders[0].Files, ",") != "script" {
		t.Fatal(report)
	}
	status, err := api.Status()
	must(t, err)
	if status.Scrub.FolderFiles != 1 || len(status.Folders) != 1 {
		t.Fatal(status)
	}
	awaitFile(t, path, []byte("wrong"))
	read, err := api.Get("docs", "script")
	must(t, err)
	checkBody(t, read, []byte("first"))
	must(t, api.Sub("docs", "cache"))
	if after := placementInfo(t, lab, "docs"); after.Folder != "" {
		t.Fatal(after)
	}
	awaitFile(t, path, []byte("wrong"))
}

func TestVaultFolderHold(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	dir := t.TempDir()
	for i := range 24 {
		must(t, os.WriteFile(filepath.Join(dir, fmt.Sprint(i)), []byte("saved"), 0600))
	}
	_, err := lab.api.AddFolder(dir, "docs")
	must(t, err)
	for i := range 24 {
		must(t, os.Remove(filepath.Join(dir, fmt.Sprint(i))))
	}
	must(t, lab.api.RescanFolder(dir))
	stop()
	lab.start(t)
	must(t, lab.api.RescanFolder(dir))
	held, err := lab.api.Held("docs")
	must(t, err)
	if len(held) != 24 || placementInfo(t, lab, "docs").Objects != 24 {
		t.Fatal(held)
	}
	if _, err = os.Stat(filepath.Join(dir, "0")); !os.IsNotExist(err) {
		t.Fatal("restored before decision")
	}
	n, err := lab.api.RejectHeld("docs")
	must(t, err)
	if n != 24 {
		t.Fatal(n)
	}
	must(t, lab.api.RescanFolder(dir))
	for i := range 24 {
		path := filepath.Join(dir, fmt.Sprint(i))
		awaitFile(t, path, []byte("saved"))
		must(t, os.Remove(path))
	}
	must(t, lab.api.RescanFolder(dir))
	n, err = lab.api.AcceptHeld("docs")
	must(t, err)
	if n != 24 || placementInfo(t, lab, "docs").Objects != 0 {
		t.Fatal(n)
	}
	must(t, lab.api.RemoveFolder(dir))
}

func TestVaultFolderGo(t *testing.T) {
	owner, leaf, b, _ := downloadPair(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "shared")
	data := vaultData(t, 192*1024)
	must(t, os.WriteFile(path, data, 0700))
	_, err := owner.api.AddFolder(dir, b.ID)
	must(t, err)
	awaitVault(t, "Go sees import", func() bool {
		objs, err := leaf.api.List(b.ID, nil)
		return err == nil && len(objs) == 1 && objs[0].Mode&0111 != 0
	})
	read, err := leaf.api.Get(b.ID, "shared")
	must(t, err)
	checkBody(t, read, data)
	_, err = leaf.api.Replace(b.ID, "shared", strings.NewReader("from Go"))
	must(t, err)
	awaitFile(t, path, []byte("from Go"))
	must(t, os.WriteFile(path, []byte("from Rust folder"), 0600))
	awaitVault(t, "automatic upload", func() bool {
		objs, err := leaf.api.List(b.ID, nil)
		return err == nil && len(objs) == 1 && objs[0].Size == int64(len("from Rust folder"))
	})
	read, err = leaf.api.Get(b.ID, "shared")
	must(t, err)
	checkBody(t, read, []byte("from Rust folder"))
	_, err = leaf.api.Put(b.ID, "another", bytes.NewReader(data), nil)
	must(t, err)
	awaitFile(t, filepath.Join(dir, "another"), data)
	_, err = leaf.api.Rm(b.ID, "shared")
	must(t, err)
	awaitVault(t, "remote deletion", func() bool { _, err := os.Stat(path); return os.IsNotExist(err) })
}

func TestVaultFolderConcurrent(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	_, err := owner.api.Put(b.ID, "doc.txt", strings.NewReader("initial"), nil)
	must(t, err)
	stop := leaf.start(t)
	awaitVault(t, "leaf adoption", func() bool { list, err := leaf.api.List(b.ID, nil); return err == nil && len(list) == 1 })
	dir := t.TempDir()
	_, err = leaf.api.AddFolder(dir, b.ID)
	must(t, err)
	path := filepath.Join(dir, "doc.txt")
	awaitFile(t, path, []byte("initial"))
	stop()
	must(t, os.WriteFile(path, []byte("offline edit"), 0600))
	_, err = owner.api.Replace(b.ID, "doc.txt", strings.NewReader("remote edit"))
	must(t, err)
	leaf.start(t)
	var copyPath string
	awaitVault(t, "both versions in working folder", func() bool {
		c, err := leaf.api.Conflicts(b.ID)
		if err != nil || len(c) != 1 {
			return false
		}
		copyPath = filepath.Join(dir, c[0].Copy.Name)
		one, _ := os.ReadFile(path)
		two, _ := os.ReadFile(copyPath)
		return string(one) == "offline edit" && string(two) == "remote edit" || string(two) == "offline edit" && string(one) == "remote edit"
	})
	must(t, os.Remove(copyPath))
	must(t, leaf.api.RescanFolder(dir))
	awaitVault(t, "conflict copy deletion resolves original", func() bool {
		c, err := owner.api.Conflicts(b.ID)
		return err == nil && len(c) == 0
	})
	list, err := leaf.api.List(b.ID, nil)
	must(t, err)
	if len(list) != 1 {
		t.Fatal(list)
	}
}

func TestVaultFolderSafety(t *testing.T) {
	lab := newVault(t)
	lab.start(t)
	lab.cmd(t, true, "create", "docs")
	lab.cmd(t, true, "create", "other")
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "name"), []byte("local"), 0600))
	_, err := lab.api.Put("docs", "name", strings.NewReader("prior"), nil)
	must(t, err)
	_, err = lab.api.AddFolder(dir, "docs")
	must(t, err)
	awaitFile(t, filepath.Join(dir, "name"), []byte("prior"))
	matches, err := filepath.Glob(filepath.Join(dir, "name.conflict-*"))
	must(t, err)
	if len(matches) != 1 {
		t.Fatal(matches)
	}
	awaitFile(t, matches[0], []byte("local"))
	if _, err = lab.api.AddFolder(filepath.Join(dir, "under"), "other"); err == nil {
		t.Fatal("overlap accepted")
	}
	if _, err = lab.api.AddFolder(t.TempDir(), "docs"); err == nil {
		t.Fatal("duplicate placement")
	}
	lab.cmd(t, false, "place", "other", "full", "--at", dir)
	nested := filepath.Join(dir, "unexpected", "disk")
	lab.cmd(t, false, "place", "other", "full", "--at", nested)
	if _, err = os.Lstat(filepath.Dir(nested)); !os.IsNotExist(err) {
		t.Fatal("created nested storage", err)
	}
	// An ignored symlink is still an unsafe parent for an incoming file.
	lab.cmd(t, true, "policy", "docs", "set", "symlinks=ignore")
	outside := t.TempDir()
	must(t, os.Symlink(outside, filepath.Join(dir, "door")))
	_, err = lab.api.Put("docs", "door/notes", strings.NewReader("never"), nil)
	must(t, err)
	if err = lab.api.RescanFolder(dir); err == nil {
		t.Fatal("unsafe parent accepted")
	}
	if _, err = os.Stat(filepath.Join(outside, "notes")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	must(t, os.Remove(filepath.Join(dir, "door")))
	must(t, lab.api.RescanFolder(dir))
	awaitFile(t, filepath.Join(dir, "door", "notes"), []byte("never"))
	lab.cmd(t, true, "policy", "docs", "set", "symlinks=record")
	_, err = lab.api.PutEntry("docs", "unsafe", "symlink", "../outside", 0)
	must(t, err)
	if err = lab.api.RescanFolder(dir); err == nil {
		t.Fatal("escaping link")
	}
	if _, err = os.Lstat(filepath.Join(dir, "unsafe")); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

// The daemon API and the editor on one device can advance the same counter.
func TestVaultFolderTwoLocalWriters(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	dir := t.TempDir()
	path := filepath.Join(dir, "notes")
	must(t, os.WriteFile(path, []byte("base"), 0600))
	_, err := lab.api.AddFolder(dir, "docs")
	must(t, err)
	stop()
	must(t, os.WriteFile(path, []byte("editor"), 0600))
	for _, text := range []string{"first", "second"} {
		src := filepath.Join(t.TempDir(), "src")
		must(t, os.WriteFile(src, []byte(text), 0600))
		lab.cmd(t, true, "replace", "docs", "notes", src)
	}
	lab.start(t)
	must(t, lab.api.RescanFolder(dir))
	awaitFile(t, path, []byte("second"))
	matches, err := filepath.Glob(filepath.Join(dir, "notes.conflict-*"))
	must(t, err)
	if len(matches) != 1 {
		t.Fatal(matches)
	}
	awaitFile(t, matches[0], []byte("editor"))
}
