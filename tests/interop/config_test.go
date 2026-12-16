package interop

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/p2p/protocol/circuitv2/client"
	"ioa.rocks/fabric/cert"
	"ioa.rocks/fabric/state"
)

func TestConfigGate(t *testing.T) {
	lab := newGateLab(t)
	config := func(ok bool, args ...string) string {
		t.Helper()
		return native(t, ok, append([]string{"config", "--state", lab.root}, args...)...)
	}
	path := filepath.Join(lab.root, "node", "config.json")
	before, err := os.ReadFile(path)
	must(t, err)
	config(false, "set", "--relay", "on")
	config(false, "set", "--queue", "invalid")
	config(false, "add", "pin", lab.addr)
	config(false, "set", "--listen", "/ip4/127.0.0.1/udp/4517")
	after, err := os.ReadFile(path)
	must(t, err)
	if string(before) != string(after) {
		t.Fatal("invalid edit changed config")
	}

	config(true, "set", "--queue", "local", "--relay", "on", "--announce", lab.addr, "--vault", "off", "--tun", "off", "--dns", "off")
	config(true, "add", "announce", lab.addr)
	config(false, "remove", "announce", lab.addr)
	dir, err := state.Open(filepath.Dir(path))
	must(t, err)
	cfg, err := dir.LoadConfig()
	must(t, err)
	if cfg.Name != "gate" || cfg.CircleDID != lab.did || !cfg.QueueHost || cfg.Listed || cfg.DNS != "off" || cfg.TUN != "off" || !slices.Equal(cfg.AnnounceAddrs, []string{lab.addr}) {
		t.Fatal(cfg)
	}
	check := func(enabled bool) {
		t.Helper()
		var live struct {
			Queue                bool `json:"queue_host"`
			Listed, Relay, Vault bool
			Announced            []string
		}
		must(t, json.Unmarshal([]byte(native(t, true, "status", "--state", lab.root)), &live))
		if live.Queue != enabled || live.Listed != enabled || live.Relay != enabled || live.Vault == enabled || (len(live.Announced) == 1) != enabled {
			t.Fatal(live)
		}
	}
	wait, stop := nativeNode(t, lab.root)
	addr := wait("Listening ")
	check(true)
	gate, err := peer.AddrInfoFromString(addr)
	must(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stranger := node(t)
	lab.connect(t, ctx, *gate, stranger, "leaf", cert.CmdMember)
	_, err = client.Reserve(ctx, stranger, *gate)
	must(t, err)
	config(true, "set", "--queue", "off", "--relay", "off", "--vault", "on")
	config(true, "remove", "announce", lab.addr)
	check(true)
	stop()
	restarted, stopDark := nativeNode(t, lab.root)
	restarted("Listening ")
	check(false)
	stopDark()

	// An operator pin survives a restart without any gate flags.
	pin := func(action string) {
		native(t, true, "config", "--state", lab.owner, action, "pin", addr)
	}
	pin("add")
	pin("add")
	var settings struct{ Bootstrap []string }
	must(t, json.Unmarshal([]byte(native(t, true, "config", "--state", lab.owner, "show")), &settings))
	if !slices.Equal(settings.Bootstrap, []string{addr}) {
		t.Fatal(settings)
	}
	operator := native(t, true, "circle", "list", "--state", lab.owner)
	var operatorID string
	for _, line := range strings.Split(operator, "\n") {
		if strings.HasPrefix(line, "desk ") {
			operatorID = strings.Fields(line)[2]
		}
	}
	config(true, "set", "--queue", operatorID)
	listed, _ := nativeNode(t, lab.root)
	listed("Listening ")
	owner, _ := nativeNode(t, lab.owner)
	owner("Authenticated gate ")
	listed("Authenticated desk ")
	native(t, true, "queue", "--state", lab.owner, "--gate", gate.ID.String(), "list")
	pin("remove")
	must(t, json.Unmarshal([]byte(native(t, true, "config", "--state", lab.owner, "show")), &settings))
	if len(settings.Bootstrap) != 0 {
		t.Fatal(settings)
	}
}

func TestConfigAnnouncementIdentity(t *testing.T) {
	lab := newGateLab(t)
	config := func(state string, ok bool, args ...string) string {
		t.Helper()
		return native(t, ok, append([]string{"config", "--state", state}, args...)...)
	}
	config(lab.owner, true, "set", "--listen", loopback, "--listen", "/ip4/127.0.0.1/udp/0/quic-v1")
	wait, _ := nativeNode(t, lab.owner, "--listed")
	for i := 0; i < 2; i++ {
		endpoint, _, found := strings.Cut(wait("Listening "), "/p2p/")
		if !found {
			t.Fatal("missing peer ID")
		}
		if output := config(lab.owner, true, "add", "announce", endpoint); !strings.Contains(output, "Verified "+endpoint+" as ") {
			t.Fatal(output)
		}
		previous := config(lab.root, true, "show")
		if output := config(lab.root, false, "add", "announce", endpoint); !strings.Contains(output, "expected ") {
			t.Fatal(output)
		}
		if config(lab.root, true, "show") != previous {
			t.Fatal("mismatched endpoint saved")
		}
		if output := config(lab.root, true, "add", "announce", endpoint, "--force"); !strings.Contains(output, "identity mismatch") {
			t.Fatal(output)
		}
	}
	config(lab.root, false, "set", "--announce", "/ip4/127.0.0.1/tcp/0", "--force")
	if output := config(lab.root, true, "add", "announce", lab.addr); !strings.Contains(output, "could not verify") {
		t.Fatal(output)
	}
}
