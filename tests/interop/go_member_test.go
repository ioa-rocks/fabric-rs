package interop

import (
	"path/filepath"
	"testing"
	"time"

	"ioa.rocks/fabric/circle"
	fabric "ioa.rocks/fabric/daemon"
	"ioa.rocks/fabric/state"
)

// Configure a disposable Go member with Rust-issued credentials.
// Its caller starts and stops the daemon along with any app services.
func newGoMember(t *testing.T, owner, path string, listed bool) *fabric.Daemon {
	t.Helper()
	dir, err := state.Open(filepath.Join(path, "node"))
	must(t, err)
	held, err := circle.Open(filepath.Join(dir.Path, "circles", "lab"))
	must(t, err)
	now := time.Now()
	roster, err := circle.OpenRoster(held, now)
	must(t, err)
	for _, root := range []string{owner, path} {
		node, err := state.Open(filepath.Join(root, "node"))
		must(t, err)
		cert, err := node.LoadCert()
		must(t, err)
		roster, _, err = roster.Add(cert.Stmt, now)
		must(t, err)
	}
	must(t, roster.Save())
	if listed {
		cfg, err := dir.LoadConfig()
		must(t, err)
		cfg.Listed = true
		must(t, dir.SaveConfig(cfg))
	}
	fd, err := fabric.New(dir)
	must(t, err)
	fd.DisableTUN = true
	fd.Circle = fabric.NewCircleService(fd.Host, fd.Auth, circle.Root(dir.Path))
	fd.Circle.SetOwnCert(fd.OwnCert)
	fd.Circle.SetHome(fd.CircleDID, fd.Roots, fd.Store.CertIn)
	fd.Circle.SetPeerTable(fd.Store)
	fd.Circle.AttachSync(fd.Sync)
	return fd
}
