package interop

import (
	"strings"
	"testing"
)

// The owner signed wildcard rights for this device and both buckets.
// Only the device decides which one to accept and whether to publish.
func TestLocalParticipation(t *testing.T) {
	owner, leaf, docs := vaultPair(t)
	status, err := owner.api.Status()
	must(t, err)
	owner.cmd(t, true, "create", "unwanted")
	obj, err := owner.api.Put(docs.ID, "first", strings.NewReader("from owner"), nil)
	must(t, err)
	config := func(ok bool, args ...string) {
		native(t, ok, append([]string{"config", "--state", leaf.root}, args...)...)
	}
	config(true, "set", "--vault-default", "deny", "--astral", "off")
	config(false, "bucket", docs.ID[:8], "share")
	config(true, "bucket", docs.ID, "pull", "--peer", status.PeerID)
	config(true, "tun-peers", status.PeerID)
	stop := leaf.start(t)
	awaitObject(t, leaf, docs.ID, obj)
	buckets, err := leaf.api.Buckets()
	must(t, err)
	if len(buckets) != 1 || buckets[0].ID != docs.ID {
		t.Fatal("unexpected catalog", buckets)
	}
	must(t, leaf.api.Sub(docs.ID, "cache"))
	body, err := leaf.api.Get(docs.ID, obj.ID)
	must(t, err)
	checkBody(t, body, []byte("from owner"))
	if _, err := leaf.api.Rename(docs.ID, obj.ID, "edit"); err == nil {
		t.Fatal("pull-only device changed an object")
	}
	stop()
	config(true, "forget-bucket", docs.ID)
	config(true, "tun-peers", "--all")
	if list := leaf.cmd(t, true, "list"); list != "[]" {
		t.Fatal("offline CLI exposed blocked catalog", list)
	}
	leaf.cmd(t, false, "get", docs.ID, obj.ID)
	stop = leaf.start(t)
	buckets, err = leaf.api.Buckets()
	must(t, err)
	if len(buckets) != 0 {
		t.Fatal("saved data still visible after opt-out")
	}
	stop()
	config(true, "bucket", docs.ID, "metadata")
	leaf.start(t)
	awaitObject(t, leaf, docs.ID, obj)
	if _, err := leaf.api.Get(docs.ID, obj.ID); err == nil {
		t.Fatal("metadata mode exposed previously cached bytes")
	}
}
