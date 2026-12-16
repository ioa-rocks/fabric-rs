package interop

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	fabric "ioa.rocks/fabric/daemon"
	"ioa.rocks/fabric/vault/daemon"
	"ioa.rocks/fabric/vault/store"
)

func awaitVault(t *testing.T, what string, condition func() bool) {
	t.Helper()
	end := time.Now().Add(10 * time.Second)
	for !condition() {
		if time.Now().After(end) {
			t.Fatal("timed out waiting for", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func vaultPair(t *testing.T) (vaultLab, vaultLab, daemon.BucketInfo) {
	t.Helper()
	lab := newVault(t)
	wait, _ := nativeNode(t, lab.root)
	addr := wait("Listening ")
	var b daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "create", "docs")), &b))
	path := filepath.Join(t.TempDir(), "leaf")
	id := native(t, true, "device", "--state", path)
	native(t, true, "circle", "admit", "--state", lab.root, "--passphrase-file", lab.pass, "--gate", addr, "--name", "leaf", id, "--out", path+".bundle")
	native(t, true, "join", "--state", path, path+".bundle", "--listen", loopback)
	wait("Member leaf ")
	leaf := vaultLab{path, lab.pass, daemon.NewClient(filepath.Join(path, "store", "vault"))}
	return lab, leaf, b
}

// Attach the real Go Vault subsystem before starting its Fabric host.
func goVault(t *testing.T, lab vaultLab, leaf *vaultLab, b daemon.BucketInfo) *fabric.Daemon {
	t.Helper()
	fd := newGoMember(t, lab.root, leaf.root, false)
	path := filepath.Join(leaf.root, "data")
	st, err := store.Open(path, fd.Circle.Root())
	must(t, err)
	vd, err := daemon.New(st, fd)
	must(t, err)
	fabricDone, vaultDone := make(chan error, 1), make(chan error, 1)
	go func() { fabricDone <- fd.Run() }()
	go func() { vaultDone <- vd.Run() }()
	t.Cleanup(func() { vd.Stop(); must(t, <-vaultDone); fd.Stop(); must(t, <-fabricDone) })
	leaf.api = daemon.NewClient(path)
	t.Cleanup(func() {
		if t.Failed() {
			t.Log(leaf.api.Status())
			t.Log(leaf.api.Buckets())
			t.Log(leaf.api.List(b.ID, nil))
			for _, remote := range fd.Host.Network().Peers() {
				t.Log("shared", fd.Circle.SharedKnown(remote), "allowed", fd.Auth.Allows(remote, daemon.SyncProtocol))
			}
		}
	})
	return fd
}

func TestVaultSync(t *testing.T) {
	for _, language := range []string{"rust", "go"} {
		t.Run(language, func(t *testing.T) {
			lab, leaf, b := vaultPair(t)
			content := bytes.Repeat([]byte("large enough to cross groups"), 5000)
			obj, err := lab.api.Put("docs", "first", bytes.NewReader(content), []string{"draft"})
			must(t, err)
			if language == "go" {
				goVault(t, lab, &leaf, b)
			} else {
				leaf.start(t)
			}
			awaitVault(t, "initial signed bucket and head", func() bool {
				list, err := leaf.api.List(b.ID, nil)
				return err == nil && len(list) == 1 && list[0].Blob == obj.Blob
			})
			if language == "go" {
				rc, err := leaf.api.Get(b.ID, obj.ID)
				must(t, err)
				checkBody(t, rc, content)
			} else {
				if _, err := leaf.api.Tag(b.ID, obj.ID, []string{"bad"}, nil); err == nil {
					t.Fatal("new bucket should be metadata only")
				}
			}
			must(t, leaf.api.Sub(b.ID, "cache"))
			_, err = leaf.api.Rename(b.ID, obj.ID, "renamed")
			must(t, err)
			_, err = leaf.api.Tag(b.ID, obj.ID, []string{"edited"}, []string{"draft"})
			must(t, err)
			added, err := leaf.api.Put(b.ID, "second", strings.NewReader("from leaf"), []string{strings.Repeat("x", 40000)})
			must(t, err)
			awaitVault(t, "reverse edit and creation", func() bool {
				list, err := lab.api.List(b.ID, []string{"edited"})
				if err != nil || len(list) != 1 || list[0].Name != "renamed" || len(list[0].Tags) != 1 {
					return false
				}
				list, err = lab.api.List(b.ID, nil)
				return err == nil && len(list) == 2
			})
			lab.cmd(t, true, "policy", "docs", "set", "copies=4")
			awaitVault(t, "policy revision", func() bool {
				policy, err := leaf.api.Policy(b.ID)
				return err == nil && policy.Copies == 4
			})
			_, err = leaf.api.Rm(b.ID, added.ID)
			must(t, err)
			awaitVault(t, "incoming tombstone", func() bool {
				rows, err := lab.api.Trash(b.ID)
				return err == nil && len(rows) == 1 && rows[0].ID == added.ID
			})
		})
	}
}

func TestVaultConcurrent(t *testing.T) {
	lab, leaf, b := vaultPair(t)
	obj, err := lab.api.Put(b.ID, "notes.txt", strings.NewReader("original"), nil)
	must(t, err)
	stop := leaf.start(t)
	awaitVault(t, "base revision", func() bool {
		list, err := leaf.api.List(b.ID, nil)
		return err == nil && len(list) == 1
	})
	must(t, leaf.api.Sub(b.ID, "cache"))
	stop()
	file := filepath.Join(t.TempDir(), "edit")
	must(t, os.WriteFile(file, []byte("from leaf"), 0600))
	leaf.cmd(t, true, "replace", "docs", obj.ID, file)
	_, err = lab.api.Replace("docs", obj.ID, strings.NewReader("from desk"))
	must(t, err)
	leaf.start(t)
	awaitVault(t, "same conflict and winner", func() bool {
		a, _ := lab.api.Conflicts(b.ID)
		z, _ := leaf.api.Conflicts(b.ID)
		return len(a) == 1 && len(z) == 1 && a[0].Copy.Name == z[0].Copy.Name && a[0].Object.Blob == z[0].Object.Blob && a[0].Copy.Blob != a[0].Object.Blob
	})
	_, err = lab.api.Resolve(b.ID, obj.ID)
	must(t, err)
	awaitVault(t, "resolution", func() bool {
		c, err := leaf.api.Conflicts(b.ID)
		return err == nil && len(c) == 0
	})
}

func TestVaultHeld(t *testing.T) {
	owner, leaf, b := vaultPair(t)
	owner.cmd(t, true, "policy", "docs", "set", "hold_min_count=2", "hold_min_percent=1")
	var ids []string
	for _, name := range []string{"one", "two", "three"} {
		obj, err := owner.api.Put(b.ID, name, strings.NewReader(name), nil)
		must(t, err)
		ids = append(ids, obj.ID)
	}
	stop := leaf.start(t)
	awaitVault(t, "three initial files and hold policy", func() bool {
		list, err := leaf.api.List(b.ID, nil)
		p, e := leaf.api.Policy(b.ID)
		return e == nil && p.HoldMinCount == 2 && err == nil && len(list) == 3
	})
	must(t, leaf.api.Sub(b.ID, "cache"))
	_, err := owner.api.Rm(b.ID, ids[0])
	must(t, err)
	awaitVault(t, "first deletion below threshold", func() bool {
		trash, err := leaf.api.Trash(b.ID)
		return err == nil && len(trash) == 1
	})
	stop()
	_, err = owner.api.Rm(b.ID, ids[1])
	must(t, err)
	stop = leaf.start(t)
	awaitVault(t, "window across restart", func() bool {
		held, err := leaf.api.Held(b.ID)
		return err == nil && len(held) == 1 && held[0].ID == ids[1]
	})
	stop()
	var info []daemon.BucketInfo
	must(t, json.Unmarshal([]byte(leaf.cmd(t, true, "list")), &info))
	if len(info) != 1 || info[0].HeldDeletions != 1 {
		t.Fatal("missing held count", info)
	}
	if !strings.Contains(leaf.cmd(t, true, "held", "docs"), ids[1]) {
		t.Fatal("lost deletion on disk")
	}
	leaf.cmd(t, true, "held", "docs", "reject")
	leaf.start(t)
	awaitVault(t, "rejected deletion restored on deleting node", func() bool {
		list, err := owner.api.List(b.ID, nil)
		return err == nil && len(list) == 2
	})
	_, err = owner.api.Rm(b.ID, ids[2])
	must(t, err)
	awaitVault(t, "next deletion held", func() bool {
		held, err := leaf.api.Held(b.ID)
		return err == nil && len(held) == 1 && held[0].ID == ids[2]
	})
	must(t, leaf.api.Sub(b.ID, "none"))
	if _, err := leaf.api.AcceptHeld(b.ID); err == nil {
		t.Fatal("none approved held deletion")
	}
	must(t, leaf.api.Sub(b.ID, "cache"))
	n, err := leaf.api.AcceptHeld(b.ID)
	must(t, err)
	held, err := leaf.api.Held(b.ID)
	must(t, err)
	trash, err := leaf.api.Trash(b.ID)
	must(t, err)
	if n != 1 || len(held) != 0 || len(trash) != 2 {
		t.Fatal(n, held, trash)
	}
}
