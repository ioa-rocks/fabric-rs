package interop

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zeebo/blake3"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/vault/bucket"
	"ioa.rocks/fabric/vault/daemon"
	"ioa.rocks/fabric/vault/store"
)

type vaultLab struct {
	root, pass string
	api        *daemon.Client
}

func newVault(t *testing.T) vaultLab {
	t.Helper()
	dir := t.TempDir()
	root, pass := filepath.Join(dir, "d"), filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("dispose"), 0600))
	native(t, true, "circle", "init", "--name", "lab", "--device", "desk", "--state", root, "--passphrase-file", pass, "--listen", loopback)
	return vaultLab{root, pass, daemon.NewClient(filepath.Join(root, "store", "vault"))}
}

func (lab vaultLab) cmd(t *testing.T, ok bool, args ...string) string {
	t.Helper()
	return native(t, ok, append([]string{"bucket", "--state", lab.root, "--passphrase-file", lab.pass}, args...)...)
}

func (lab vaultLab) start(t *testing.T) func() {
	t.Helper()
	wait, stop := nativeNode(t, lab.root)
	wait("Listening ")
	must(t, lab.api.Ping())
	return stop
}

func TestVaultCatalog(t *testing.T) {
	lab := newVault(t)
	// Create offline. A running Rust daemon and the sibling Go SDK must
	// see the exact same signed records.
	var info daemon.BucketInfo
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "create", "photos")), &info))
	if info.Sub != "full" || len(info.ID) != 64 {
		t.Fatal(info)
	}
	lab.start(t)
	lab.cmd(t, true, "policy", "photos", "set", "copies=3", "trash_days=12", "version_days=4", "ignore=tmp,*.log", "symlinks=ignore", "nested_repos=sync", "hold_min_count=4", "hold_min_percent=9")
	var signed struct {
		Genesis []byte `json:"genesis_b64"`
		Policy  []byte `json:"policy_b64"`
	}
	must(t, json.Unmarshal([]byte(lab.cmd(t, true, "signed", info.ID[:8])), &signed))
	b, err := bucket.Unmarshal(signed.Genesis)
	must(t, err)
	must(t, b.Verify())
	id, err := b.ID()
	must(t, err)
	if id != info.ID || b.Genesis.Name != "photos" {
		t.Fatal(b)
	}
	p, err := bucket.UnmarshalPolicy(signed.Policy)
	must(t, err)
	must(t, bucket.VerifyPolicy(p, b))
	if p.Policy.Version != 2 || p.Policy.VersionDays != 4 || p.Policy.Copies != 3 || len(p.Policy.Ignore) != 2 {
		t.Fatal(p)
	}
	if _, err := lab.api.SetPolicy(id, signed.Policy); err == nil {
		t.Fatal("accepted replayed policy")
	}
	held, err := circle.Open(filepath.Join(lab.root, "node", "circles", "lab"))
	must(t, err)
	owner, err := held.Unlock("dispose")
	must(t, err)
	next, err := store.SignPolicyRevision(owner, p.Policy, func(p *bucket.Policy) { p.Copies = 7 })
	must(t, err)
	bad := bytes.Clone(next)
	bad[len(bad)-1] ^= 1
	if _, err := lab.api.SetPolicy(id, bad); err == nil {
		t.Fatal("accepted altered policy")
	}
	applied, err := lab.api.SetPolicy(id, next)
	must(t, err)
	if applied.Copies != 7 || applied.Version != 3 {
		t.Fatal(applied)
	}
	genesis, policy, err := store.SignBucket(owner, "from-go")
	must(t, err)
	if _, err := lab.api.CreateBucket(genesis, next); err == nil {
		t.Fatal("accepted mismatched policy")
	}
	created, err := lab.api.CreateBucket(genesis, policy)
	must(t, err)
	if created.Name != "from-go" || created.Owner != info.Owner {
		t.Fatal(created)
	}
	_, foreign, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	g, praw, err := store.SignBucket(foreign, "foreign")
	must(t, err)
	if _, err := lab.api.CreateBucket(g, praw); err == nil {
		t.Fatal("accepted foreign bucket")
	}
	list, err := lab.api.Buckets()
	must(t, err)
	if len(list) != 2 {
		t.Fatal(list)
	}
	lab.cmd(t, false, "policy", id, "set", "hold_min_percent=108")
}

func checkBody(t *testing.T, body io.ReadCloser, want []byte) {
	t.Helper()
	got, err := io.ReadAll(body)
	must(t, body.Close())
	must(t, err)
	if !bytes.Equal(got, want) {
		t.Fatalf("received %d bytes, wanted %d", len(got), len(want))
	}
}

func TestVaultObjects(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	api := lab.api
	const name = "test bucket"
	lab.cmd(t, true, "create", name)
	data := bytes.Repeat([]byte("raw\x00vault"), 200000)
	put, err := api.Put(name, "detroit/猫.jpg", bytes.NewReader(data), []string{"cats", "inbox"})
	must(t, err)
	if put.Blob != fmt.Sprintf("%x", blake3.Sum256(data)) || put.Size != int64(len(data)) {
		t.Fatal(put)
	}
	content, err := api.GetRange(name, put.ID, "", 30000, 100001)
	must(t, err)
	checkBody(t, content, data[30000:130001])
	for _, cond := range []struct {
		header http.Header
		status int
	}{
		{http.Header{"If-None-Match": {fmt.Sprintf("%q", put.Blob)}}, 304},
		{http.Header{"Range": {"bytes=1-3"}, "If-Range": {"\"other\""}}, 200},
		{http.Header{"Range": {"bytes=99000000-"}}, 416},
	} {
		res, err := api.Content(t.Context(), name, put.ID, "", cond.header)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != cond.status {
			t.Fatal(res.Status)
		}
	}
	got, err := api.List(name, []string{"cats", "inbox"})
	must(t, err)
	if len(got) != 1 || got[0].ID != put.ID {
		t.Fatal(got)
	}
	_, err = api.Tag(name, put.ID, []string{"fav"}, []string{"inbox"})
	must(t, err)
	page, err := api.ListPage(t.Context(), name, "", []string{"inbox"})
	must(t, err)
	if len(page.Objects) != 0 {
		t.Fatal(page)
	}
	lab.cmd(t, true, "rename", name, put.ID[:9], "a pic")
	changed, err := api.Replace(name, "a pic", strings.NewReader("replacement"))
	must(t, err)
	if changed.ID != put.ID || changed.Blob == put.Blob {
		t.Fatal(changed)
	}
	versions, err := api.Versions(name, put.ID)
	must(t, err)
	if len(versions) != 1 || versions[0].Blob != put.Blob || !versions[0].Held {
		t.Fatal(versions)
	}
	if _, err := api.GetBlob(name, put.ID, put.Blob); err == nil {
		t.Fatal("read an old hash as a current head")
	}
	rev, err := api.Revert(name, put.ID, put.Blob[:10])
	must(t, err)
	if rev.Blob != put.Blob {
		t.Fatal(rev)
	}
	_, err = api.Rm(name, put.ID)
	must(t, err)
	trash, err := api.Trash(name)
	must(t, err)
	if len(trash) != 1 || !trash[0].Deleted {
		t.Fatal(trash)
	}
	_, err = api.Restore(name, put.ID)
	must(t, err)
	_, err = api.PutEntry(name, "empty", "dir", "", 0755)
	must(t, err)
	_, err = api.PutEntry(name, "link", "symlink", "a pic", 0)
	must(t, err)
	if _, err := api.Put(name, "../escape", strings.NewReader("bad"), nil); err == nil {
		t.Fatal("accepted invalid name")
	}
	must(t, api.Sub(name, "none"))
	if _, err := api.Tag(name, put.ID, nil, []string{"cats"}); err == nil {
		t.Fatal("none accepted edit")
	}
	if _, err := api.Put(name, "bad", strings.NewReader("forbidden"), nil); err == nil {
		t.Fatal("none accepted upload")
	}
	stop()
	dir := t.TempDir()
	dest := filepath.Join(dir, "download")
	lab.cmd(t, true, "get", name, "a pic", "-o", dest)
	copy, err := os.ReadFile(dest)
	must(t, err)
	if !bytes.Equal(copy, data) {
		t.Fatal("offline download corrupted")
	}
	lab.cmd(t, false, "get", name, "a pic", "-o", dest)
	lab.cmd(t, false, "rm", name, put.ID)
	lab.cmd(t, true, "place", name, "cache")
	lab.cmd(t, true, "put", name, dest, "--name", "duplicate", "--tag", "cats")
	lab.start(t)
	list, err := api.Buckets()
	must(t, err)
	if len(list) != 1 || list[0].Files != 2 || list[0].Held != 2 || list[0].Sub != "cache" || list[0].Objects != 4 {
		t.Fatal(list)
	}
	content, err = api.Get(name, put.ID)
	must(t, err)
	checkBody(t, content, data)
	files, err := os.ReadDir(list[0].Storage)
	must(t, err)
	if len(files) != 2 {
		t.Fatal("deduplication or read-only placement failed", files)
	}
	// Narrowing the device admission removes both existing object and catalog access.
	did := native(t, true, "device", "--state", lab.root)
	native(t, true, "circle", "renew", "--state", lab.root, "--passphrase-file", lab.pass, did, "--scope", "mesh", "--out", filepath.Join(dir, "mesh.bundle"))
	deadline := time.Now().Add(5 * time.Second)
	for {
		list, err = api.Buckets()
		must(t, err)
		if len(list) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("scope withdrawal not applied")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if _, err := api.Get(name, put.ID); err == nil {
		t.Fatal("content still available after withdrawal")
	}
}

func TestVaultMaintenance(t *testing.T) {
	lab := newVault(t)
	stop := lab.start(t)
	api := lab.api
	lab.cmd(t, true, "create", "a")
	lab.cmd(t, true, "create", "b")
	lab.cmd(t, true, "policy", "a", "set", "version_days=off")
	status, err := api.Status()
	must(t, err)
	put := func(bucket, name, content string) daemon.ObjectInfo {
		t.Helper()
		obj, err := api.Put(bucket, name, strings.NewReader(content), nil)
		must(t, err)
		return obj
	}
	old := time.Now().Add(-2 * time.Hour)
	age := func(hash string) string {
		file := filepath.Join(status.Storage, hash)
		must(t, os.Chtimes(file, old, old))
		return file
	}
	a := put("a", "first", "shared")
	b := put("b", "second", "shared")
	if a.Blob != b.Blob {
		t.Fatal(a, b)
	}
	shared := age(a.Blob)
	_, err = api.Replace("a", a.ID, strings.NewReader("current"))
	must(t, err)
	// The blob is still a version of b after this overwrite.
	_, err = api.Replace("b", b.ID, strings.NewReader("replaced"))
	must(t, err)
	report, err := api.Reclaim(false)
	must(t, err)
	if report.Blobs != 0 {
		t.Fatal(report)
	}
	if _, err := os.Stat(shared); err != nil {
		t.Fatal("destroyed another bucket's version", err)
	}
	lab.cmd(t, true, "policy", "b", "set", "version_days=off")
	report, err = api.Reclaim(true)
	must(t, err)
	if report.Blobs != 1 || report.Bytes != 6 || !report.DryRun {
		t.Fatal(report)
	}
	_, err = os.Stat(shared)
	must(t, err)
	report, err = api.Reclaim(false)
	must(t, err)
	if report.Blobs != 1 {
		t.Fatal(report)
	}
	if _, err := os.Stat(shared); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	// Renew arrival even on dedup. Young orphans and tombstones stay.
	c := put("a", "throwaway", "young")
	_, err = api.Replace("a", c.ID, strings.NewReader("current"))
	must(t, err)
	d := put("b", "gone", "trash")
	age(d.Blob)
	_, err = api.Rm("b", d.ID)
	must(t, err)
	report, err = api.Reclaim(false)
	must(t, err)
	if report.Young != 1 || report.Blobs != 0 {
		t.Fatal(report)
	}
	if _, err := api.Restore("b", d.ID); err != nil {
		t.Fatal(err)
	}

	damaged := filepath.Join(status.Storage, d.Blob)
	must(t, os.WriteFile(damaged, []byte("crash"), 0600))
	dest := filepath.Join(t.TempDir(), "copy")
	lab.cmd(t, false, "get", "b", d.ID, "-o", dest)
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("published a corrupt download", err)
	}
	scrub, err := api.Scrub("a")
	must(t, err)
	if len(scrub.Corrupt) != 0 {
		t.Fatal("scrub crossed scope")
	}
	status, err = api.Status()
	must(t, err)
	if status.Scrub.Completed != 0 || status.Scrub.Running {
		t.Fatal("scoped scrub advanced whole-device progress", status.Scrub)
	}
	scrub, err = api.Scrub("")
	must(t, err)
	if len(scrub.Corrupt) != 1 || scrub.Corrupt[0].Hash != d.Blob || scrub.Unreadable != 0 {
		t.Fatal(scrub)
	}
	stop()
	lab.start(t)
	status, err = api.Status()
	must(t, err)
	if status.Scrub.Completed <= 0 || status.Scrub.Running || status.Scrub.Quarantined != 1 {
		t.Fatal("bad scrub status after restart", status.Scrub)
	}
	saved := filepath.Join(status.Storage, "corrupt", d.Blob)
	for i := 0; i < 2; i++ {
		report, err = api.Reclaim(false)
		must(t, err)
		if report.Blobs != 0 {
			t.Fatal(report)
		}
		got, err := os.ReadFile(saved)
		must(t, err)
		if string(got) != "crash" {
			t.Fatal("damaged content lost")
		}
	}
	if _, err := api.Get("b", d.ID); err == nil {
		t.Fatal("served corrupt content")
	}
	put("b", "repair", "trash")
	if _, err := os.Stat(saved); !os.IsNotExist(err) {
		t.Fatal("quarantine not cleared after repair", err)
	}
	status, err = api.Status()
	must(t, err)
	if status.Scrub.Quarantined != 0 {
		t.Fatal("stale scrub status", status.Scrub)
	}
	content, err := api.Get("b", d.ID)
	must(t, err)
	checkBody(t, content, []byte("trash"))
}
