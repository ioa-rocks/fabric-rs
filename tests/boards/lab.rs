//! A temporary Rust circle using only loopback listeners.
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant},
};

const BIN: &str = env!("CARGO_BIN_EXE_fabric-rs");
pub const BOARD: &str = "subject:project";
const LOOPBACK: &str = "/ip4/127.0.0.1/tcp/0";

pub struct Node(pub PathBuf);
pub struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        // Simulate a crash, including on the restart path.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub fn wait(mut condition: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(25);
    while !condition() {
        assert!(Instant::now() < end, "condition did not converge");
        thread::sleep(Duration::from_millis(100));
    }
}

pub fn success(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().into()
}

pub fn refused(output: Output, reason: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains(reason),
        "unexpected response: {error}"
    );
}

impl Node {
    pub fn command(&self, operation: &str) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.args([operation, "--state"]).arg(&self.0);
        cmd
    }

    pub fn owner(&self, args: &[&str]) -> String {
        let pass = self.0.with_extension("pass");
        success(
            self.command("circle")
                .args(args)
                .arg("--passphrase-file")
                .arg(pass)
                .output()
                .unwrap(),
        )
    }

    pub fn host(dir: &Path) -> Self {
        let nas = Self(dir.join("nas"));
        fs::write(nas.0.with_extension("pass"), "temporary test password").unwrap();
        nas.owner(&[
            "init", "--name", "lab", "--device", "nas", "--listen", LOOPBACK,
        ]);
        nas
    }

    pub fn start(&self) -> (Running, String) {
        let log = self.0.with_extension("log");
        let mut running = Running(
            self.command("up")
                .args(["--no-tun", "--listed"])
                .stdout(fs::File::create(&log).unwrap())
                .spawn()
                .unwrap(),
        );
        let mut addr = None;
        wait(|| {
            assert!(running.0.try_wait().unwrap().is_none(), "node stopped");
            addr = fs::read_to_string(&log)
                .unwrap()
                .lines()
                .find_map(|s| s.strip_prefix("Listening ").map(str::to_owned));
            addr.is_some()
        });
        (running, addr.unwrap())
    }

    pub fn admit(&self, name: &str, addr: &str) -> Self {
        let node = Self(self.0.with_file_name(name));
        let did = success(node.command("device").output().unwrap());
        let bundle = node.0.with_extension("bundle");
        self.owner(&[
            "admit",
            "--name",
            name,
            "--gate",
            addr,
            "--out",
            bundle.to_str().unwrap(),
            &did,
        ]);
        success(
            node.command("join")
                .args(["--listen", LOOPBACK])
                .arg(bundle)
                .output()
                .unwrap(),
        );
        node
    }

    pub fn request(&self, args: &[&str]) -> Output {
        self.command("astral").args(args).output().unwrap()
    }

    pub fn astral(&self, args: &[&str]) -> Value {
        serde_json::from_str(&success(self.request(args))).unwrap()
    }

    pub fn connected(&self) -> Running {
        let (running, _) = self.start();
        wait(|| {
            let s = self.astral(&["status"]);
            s["placements"]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v["name"] == BOARD)
                && s["connected"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "nas")
        });
        running
    }
}

pub fn worker(key: &Path, action: &[&str]) -> Output {
    Command::new(BIN)
        .args(["astral", "worker", "--key"])
        .arg(key)
        .args(action)
        .output()
        .unwrap()
}
