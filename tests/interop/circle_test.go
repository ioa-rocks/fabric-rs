package interop

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"ioa.rocks/fabric/circle"
	"ioa.rocks/fabric/did"
	"ioa.rocks/fabric/statement"
)

const loopback = "/ip4/127.0.0.1/tcp/0"

func native(t *testing.T, success bool, args ...string) string {
	t.Helper()
	return nativeInput(t, success, "", args...)
}

func nativeInput(t *testing.T, success bool, input string, args ...string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), args...)
	if input != "" {
		cmd.Stdin = strings.NewReader(input)
	}
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil || (err == nil) != success {
		t.Fatalf("%v: %v %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func nativeNode(t *testing.T, root string, flags ...string) (func(string) string, func()) {
	t.Helper()
	return nativeProcess(t, root, false, flags...)
}

func nativeProcess(t *testing.T, root string, revoked bool, flags ...string) (func(string) string, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, os.Getenv("FABRIC_RS"), "up", "--state", root, "--no-tun")
	cmd.Args = append(cmd.Args, flags...)
	var log strings.Builder
	if revoked {
		cmd.Stderr = &log
	} else {
		cmd.Stderr = os.Stderr
	}
	out, err := cmd.StdoutPipe()
	must(t, err)
	must(t, cmd.Start())
	lines := make(chan string, 128)
	go func() {
		defer close(lines)
		s := bufio.NewScanner(out)
		for s.Scan() {
			select {
			case lines <- s.Text():
			case <-ctx.Done():
				return
			}
		}
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		watchdog := time.AfterFunc(5*time.Second, cancel)
		defer watchdog.Stop()
		if revoked && !t.Failed() {
			if err := cmd.Wait(); err == nil || !strings.Contains(log.String(), "local admission revoked") {
				t.Fatalf("expected admission withdrawal: %v %s", err, log.String())
			}
			return
		}
		must(t, cmd.Process.Signal(os.Interrupt))
		must(t, cmd.Wait())
	}
	t.Cleanup(stop)
	return func(prefix string) string {
		t.Helper()
		timer := time.NewTimer(12 * time.Second)
		defer timer.Stop()
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatalf("node exited before %s", prefix)
				}
				t.Log(line)
				if strings.HasPrefix(line, prefix) {
					return strings.TrimPrefix(line, prefix)
				}
			case <-timer.C:
				t.Fatalf("missing %s", prefix)
			}
		}
	}, stop
}

func TestNativeCircle(t *testing.T) {
	dir := t.TempDir()
	owner, leaf := filepath.Join(dir, "owner"), filepath.Join(dir, "leaf")
	pass := filepath.Join(dir, "pass")
	must(t, os.WriteFile(pass, []byte("sample only\n"), 0600))
	manage := func(success bool, args ...string) string {
		t.Helper()
		return native(t, success, append([]string{"circle", "--state", owner, "--passphrase-file", pass}, args...)...)
	}
	manage(true, "init", "--name", "lab", "--device", "desk", "--listen", loopback)
	held, err := circle.Open(filepath.Join(owner, "node", "circles", "lab"))
	must(t, err)
	signing, err := held.Unlock("sample only")
	must(t, err)
	wait, stop := nativeNode(t, owner)
	addr := wait("Listening ")
	device := native(t, true, "device", "--state", leaf)
	pub, err := did.KeyFor(device)
	must(t, err)
	verify := func(file string) *circle.Admission {
		t.Helper()
		bundle, err := circle.ReadBundle(file)
		must(t, err)
		if bundle.HasKey() {
			t.Fatal("leaked owner key")
		}
		adm, err := bundle.DeviceAdmission()
		must(t, err)
		must(t, adm.Verify(pub, time.Now()))
		if adm.IP != "100.64.0.2/24" || adm.Name != "leaf" || slices.Contains(adm.Verbs, "admin") {
			t.Fatalf("unexpected terms %v", adm)
		}
		return adm
	}
	first := filepath.Join(dir, "first")
	manage(true, "admit", device, "--name", "leaf", "--gate", addr, "--out", first)
	initial := verify(first)
	wait("Member leaf ")
	wrong := filepath.Join(dir, "wrong")
	native(t, true, "device", "--state", wrong)
	native(t, false, "join", "--state", wrong, first)
	native(t, true, "join", "--state", leaf, "--listen", loopback, first)
	native(t, false, "circle", "--state", leaf, "export", "--out", filepath.Join(dir, "leak"))
	peer, closePeer := nativeProcess(t, leaf, true)
	peer("Authenticated desk ")
	peer("Sync ")
	wait("Authenticated leaf ")
	wait("Sync ")
	next := filepath.Join(dir, "next")
	manage(true, "renew", device, "--out", next)
	renewed := verify(next)
	if !slices.Equal(renewed.Verbs, initial.Verbs) || renewed.Stmt.Payload.Exp <= initial.Stmt.Payload.Exp {
		t.Fatal("bad renewal")
	}
	manage(true, "revoke", device)
	wait("Withdrawn ")
	closePeer()
	stop()
	raw, err := os.ReadFile(filepath.Join(owner, "node", "roster.cbor"))
	must(t, err)
	var set struct {
		Cuts [][]byte `cbor:"r"`
	}
	must(t, cbor.Unmarshal(raw, &set))
	if len(set.Cuts) != 1 {
		t.Fatal("expected a single removal")
	}
	removal, err := statement.Decode(set.Cuts[0])
	must(t, err)
	roster := circle.NewRoster(statement.NewDIDRoot(held.Config.DID))
	roster, _, err = roster.Add(renewed.Stmt, time.Now())
	must(t, err)
	roster, _, err = roster.AddRevocation(removal)
	must(t, err)
	if !roster.Removed(device) {
		t.Fatal("Go ignored Rust removal")
	}
	restarted, _ := nativeNode(t, owner)
	restarted("Listening ")
	if strings.Contains(manage(true, "list"), "leaf ") {
		t.Fatal("forgot removal on restart")
	}
	restoredFile := filepath.Join(dir, "restored")
	manage(false, "renew", device, "--out", restoredFile)
	manage(true, "restore", device, "--out", restoredFile)
	restored := verify(restoredFile)
	roster, _, err = roster.Add(restored.Stmt, time.Now())
	must(t, err)
	if _, ok := roster.Live(device, time.Now()); !ok {
		t.Fatal("Go rejected restoration")
	}
	restarted("Member leaf ")
	native(t, true, "join", "--state", leaf, restoredFile)
	native(t, false, "join", "--state", leaf, first)

	// A Go-issued gate admission installs on Rust with no ownership or TUN.
	gate := native(t, true, "device", "--state", wrong)
	gateKey, err := did.KeyFor(gate)
	must(t, err)
	admission, err := circle.AdmitWith(signing, nil, held.Config.DID, gateKey, time.Now(), time.Hour, circle.GateVerbs, &statement.Meta{Name: "gate"})
	must(t, err)
	bundle, err := circle.NewDeviceBundle(held, admission, nil)
	must(t, err)
	data, err := json.Marshal(bundle)
	must(t, err)
	gateFile := filepath.Join(dir, "go-gate")
	must(t, os.WriteFile(gateFile, data, 0600))
	native(t, true, "join", "--state", wrong, gateFile)
	if got := native(t, true, "circle", "--state", wrong, "list"); !strings.Contains(got, "gate ") || strings.Contains(got, "100.64.") {
		t.Fatal(got)
	}
}

func TestNativeOwner(t *testing.T) {
	dir := t.TempDir()
	owner, copyDir := filepath.Join(dir, "owner"), filepath.Join(dir, "copy")
	pass, next := filepath.Join(dir, "pass"), filepath.Join(dir, "next")
	must(t, os.WriteFile(pass, []byte("original"), 0600))
	must(t, os.WriteFile(next, []byte("changed"), 0600))
	native(t, true, "circle", "init", "--state", owner, "--name", "lab", "--device", "one", "--passphrase-file", pass)
	native(t, true, "circle", "passphrase", "--state", owner, "--passphrase-file", pass, "--new-passphrase-file", next)
	export := filepath.Join(dir, "export")
	native(t, true, "circle", "export", "--state", owner, "--out", export)
	native(t, false, "join", "--state", copyDir, "--owner-name", "two", "--passphrase-file", pass, export)
	native(t, true, "join", "--state", copyDir, "--owner-name", "two", "--passphrase-file", next, export)
	list := native(t, true, "circle", "list", "--state", copyDir)
	if !strings.Contains(list, "owner=true") || !strings.Contains(list, "100.64.0.2/24") {
		t.Fatal(list)
	}
	held, err := circle.Open(filepath.Join(copyDir, "node", "circles", "lab"))
	must(t, err)
	_, err = held.Unlock("changed")
	must(t, err)
}
