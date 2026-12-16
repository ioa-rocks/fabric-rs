package interop

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestVaultProject(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	lab.cmd(t, true, "create", "docs")
	api := lab.api
	first, err := api.Put("docs", "scripts/run.sh", strings.NewReader("first"), nil)
	must(t, err)
	mode := uint32(0755)
	stamp := time.Date(2026, 1, 15, 14, 0, 0, 0, time.UTC).UnixNano()
	_, err = api.SetAttr("docs", first.ID, &mode, &stamp)
	must(t, err)
	must(t, api.SubAt("docs", "cache", t.TempDir()))
	second, err := api.Put("docs", "scripts/run.sh", strings.NewReader("second"), nil)
	must(t, err)
	_, err = api.Put("docs", "scripts/run.sh", strings.NewReader("second"), nil)
	must(t, err)
	_, err = api.PutEntry("docs", "empty", "dir", "", 0755)
	must(t, err)
	_, err = api.PutEntry("docs", "scripts/link", "symlink", "../scripts/run.sh", 0)
	must(t, err)
	conflicts, err := api.Conflicts("docs")
	must(t, err)
	if len(conflicts) != 1 || conflicts[0].Object.ID != second.ID || !strings.HasPrefix(conflicts[0].Copy.Name, "scripts/run.conflict-") {
		t.Fatal(conflicts)
	}
	if b := placementInfo(t, lab, "docs"); b.Conflicts != 1 || b.Objects != 5 {
		t.Fatal(b)
	}
	dest := t.TempDir()
	n, err := api.Project("docs", dest)
	must(t, err)
	if n != 4 {
		t.Fatal("projected", n)
	}
	original := filepath.Join(dest, "scripts/run.sh")
	awaitFile(t, original, []byte("first"))
	awaitFile(t, filepath.Join(dest, conflicts[0].Copy.Name), []byte("second"))
	link, err := os.Readlink(filepath.Join(dest, "scripts/link"))
	must(t, err)
	if link != "../scripts/run.sh" {
		t.Fatal(link)
	}
	d, err := os.Stat(filepath.Join(dest, "empty"))
	must(t, err)
	if !d.IsDir() {
		t.Fatal("lost empty directory")
	}
	meta, err := os.Stat(original)
	must(t, err)
	if meta.Mode().Perm() != 0555 || meta.ModTime().UnixNano() != stamp {
		t.Fatal(meta)
	}
	// A projected edit cannot change the blob. Preserve local files on retry.
	must(t, os.Chmod(original, 0600))
	must(t, os.WriteFile(original, []byte("edited"), 0600))
	if _, err = api.Project("docs", dest); err == nil {
		t.Fatal("overwrote nonempty directory")
	}
	awaitFile(t, original, []byte("edited"))
	r, err := api.Get("docs", first.ID)
	must(t, err)
	checkBody(t, r, []byte("first"))
	stop()
	offline := filepath.Join(t.TempDir(), "snapshot")
	lab.cmd(t, true, "project", "docs", offline)
	awaitFile(t, filepath.Join(offline, "scripts/run.sh"), []byte("first"))
}

func TestVaultProjectRefusal(t *testing.T) {
	lab := newVault(t)
	lab.start(t)
	lab.cmd(t, true, "create", "docs")
	api := lab.api
	status, err := api.Status()
	must(t, err)
	obj, err := api.Put("docs", "file", bytes.NewReader([]byte("good")), nil)
	must(t, err)
	outside := t.TempDir()
	dest := filepath.Join(outside, "snapshot")
	refuse := func() {
		t.Helper()
		if _, err := api.Project("docs", dest); err == nil {
			t.Fatal("unsafe projection")
		}
		entries, err := os.ReadDir(outside)
		must(t, err)
		if len(entries) != 0 {
			t.Fatal("partial output or staging directories", entries)
		}
	}
	hidden := filepath.Join(status.Storage, "private")
	if _, err = api.Project("docs", filepath.Join(hidden, "nested")); err == nil {
		t.Fatal("export inside Vault")
	}
	if _, err = os.Stat(hidden); !os.IsNotExist(err) {
		t.Fatal("created a directory in Vault", err)
	}
	// Both target strings are locally plausible. Together they escape the tree.
	_, err = api.PutEntry("docs", "d/up", "symlink", "..", 0)
	must(t, err)
	escape, err := api.PutEntry("docs", "d/out", "symlink", "up/../outside", 0)
	must(t, err)
	refuse()
	_, err = api.Rm("docs", escape.ID)
	must(t, err)
	must(t, os.WriteFile(filepath.Join(status.Storage, obj.Blob), []byte("evil"), 0600))
	refuse()
	if _, err = api.Project("docs", "relative"); err == nil {
		t.Fatal("relative daemon destination")
	}
}
