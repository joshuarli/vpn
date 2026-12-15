use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub type Result<T> = std::result::Result<T, String>;

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives one level below the repo root")
        .to_path_buf()
}

pub fn read(path: &Path) -> Result<String> {
    std::fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))
}

pub fn capture(cmd: &mut Command) -> Result<String> {
    let out = cmd
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("spawn {cmd:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{cmd:?} exited with {}", out.status));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("{cmd:?} printed non-UTF-8: {e}"))
}

pub fn status(cmd: &mut Command) -> Result<()> {
    let st = cmd.status().map_err(|e| format!("spawn {cmd:?}: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{cmd:?} exited with {st}"))
    }
}

pub fn sha256_file(path: &Path) -> Result<String> {
    let hash = (|| -> std::io::Result<_> {
        let mut file = std::fs::File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buffer = [0; 16 * 1024];
        loop {
            let count = match file.read(&mut buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                result => result?,
            };
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        Ok(hasher.finalize())
    })()
    .map_err(|error| format!("read {}: {error}", path.display()))?;
    Ok(format!("{hash:x}"))
}

pub fn toolchain_channel() -> Result<String> {
    let text = read(&repo_root().join("rust-toolchain.toml"))?;
    text.lines()
        .find_map(|l| {
            let l = l.trim();
            let rest = l.strip_prefix("channel")?.trim_start().strip_prefix('=')?;
            Some(rest.trim().trim_matches('"').to_owned())
        })
        .ok_or_else(|| "rust-toolchain.toml has no channel".to_owned())
}

pub fn no_args(command: &str, args: &[String]) -> Result<()> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(format!("{command} takes no arguments, got {args:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_file_hashes_empty_and_multibuffer_files() {
        let dir = std::env::temp_dir().join(format!("twice-xtask-sha256-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("bytes");
        let missing = sha256_file(&path).unwrap_err();
        assert!(missing.contains(&format!("read {}:", path.display())));

        std::fs::write(&path, []).unwrap();
        assert_eq!(sha256_file(&path).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
        let mut bytes = (0u8..=255).collect::<Vec<_>>().repeat(193);
        bytes.extend_from_slice(b"tail");
        std::fs::write(&path, bytes).unwrap();
        assert_eq!(sha256_file(&path).unwrap(),
            "a94ecb91488b5c2a66d175f5ffb15cfc3da6965b52840c4bb81d8f02aeff334a");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
