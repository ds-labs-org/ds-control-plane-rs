//! The program itself, with the settings `contreforts-config` keeps. What each
//! one does, and what is refused, is tested in `src/settings.rs`.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

const TOKEN: &str = "q7Zk2VxPw9LrT4bNc8Hy1Mf6Js3Gd5Ae";

struct Place(tempfile::TempDir);

impl Place {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("key");
        std::fs::write(&key, [7; 32]).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        Self(dir)
    }

    fn command(&self, args: &[&str], variables: &[(&str, &str)]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_ds-control-plane-rs"));
        command
            .args(args)
            .env_clear()
            .env("CONFIG_STORE_PATH", self.0.path().join("config"))
            .env("CONFIG_STORE_KEY_FILE", self.0.path().join("key"))
            .envs(variables.iter().copied());
        command
    }

    fn run(&self, args: &[&str], variables: &[(&str, &str)]) -> Output {
        self.command(args, variables).output().unwrap()
    }
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn on_disk(dir: &Path, secret: &str) -> bool {
    // Its middle: a compressed file can cut the ends off.
    let needle = &secret.as_bytes()[6..26];
    std::fs::read_dir(dir).unwrap().any(|entry| {
        let path = entry.unwrap().path();
        if path.is_dir() {
            return on_disk(&path, secret);
        }
        let bytes = std::fs::read(path).unwrap();
        bytes.windows(needle.len()).any(|w| w == needle)
    })
}

#[tokio::test]
async fn it_starts_with_the_settings_that_were_imported() {
    let place = Place::new();
    let graph = place.0.path().join("graph");
    let imported = place.run(
        &["config", "import"],
        &[
            ("PORT", "0"),
            ("BASE_URL", "https://cp.example"),
            ("GRAPH_STORE_PATH", graph.to_str().unwrap()),
            ("MANAGEMENT_BIND", "127.0.0.1:0"),
            ("MANAGEMENT_TOKEN", TOKEN),
        ],
    );
    assert!(imported.status.success(), "{}", text(&imported.stderr));
    let shown = text(&place.run(&["config", "show"], &[]).stdout);
    assert!(shown.contains("BASE_URL=https://cp.example"), "{shown}");
    let said = [shown, text(&imported.stdout), text(&imported.stderr)].concat();
    assert!(!said.contains(TOKEN), "{said}");
    assert!(!on_disk(&place.0.path().join("config"), TOKEN));

    let mut child = place.command(&[], &[]);
    let child = child.stdout(Stdio::piped()).spawn().unwrap();
    let mut running = Running(child);
    let mut log = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = None;
    let mut line = String::new();
    while port.is_none() && log.read_line(&mut line).unwrap() > 0 {
        // The colours of the log are in the way otherwise.
        port = line
            .contains("listening")
            .then(|| line.rsplit(':').next().unwrap().to_string());
        line.clear();
    }
    std::thread::spawn(move || log.read_to_end(&mut Vec::new()));
    let port = port.expect("it stopped");
    let port: String = port.chars().take_while(char::is_ascii_digit).collect();
    let url = format!("http://127.0.0.1:{port}/dsp/2025-1/catalog/request");
    let asked = reqwest::Client::new()
        .post(url)
        .json(&serde_json::json!({"@type": "CatalogRequestMessage"}));
    let catalog = asked.send().await.unwrap().text().await.unwrap();
    assert!(catalog.contains("https://cp.example"), "{catalog}");
    assert!(graph.is_dir());

    // The store is taken as long as it runs.
    let busy = place.run(&["config", "import"], &[("PORT", "1")]);
    assert!(!busy.status.success());
}

#[test]
fn it_does_not_start_on_settings_it_would_ignore() {
    let place = Place::new();
    place.run(&["config", "import"], &[("PORT", "0")]);
    let mut start = place.command(&[], &[("DCP_DID", "did:web:cp.example")]);
    let mut started = Running(start.stderr(Stdio::piped()).spawn().unwrap());
    let ended = (0..200).find_map(|_| {
        std::thread::sleep(std::time::Duration::from_millis(50));
        started.0.try_wait().unwrap()
    });
    assert!(!ended.expect("it started").success());
    let mut said = String::new();
    let mut stderr = started.0.stderr.take().unwrap();
    stderr.read_to_string(&mut said).unwrap();
    assert!(said.contains("DCP_DID"), "{said}");
    let unknown = place.run(&["config"], &[]);
    assert!(text(&unknown.stderr).contains("usage:"));
}
