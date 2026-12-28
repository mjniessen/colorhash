use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

struct Tree(PathBuf);
impl Tree {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("colorhash-{}-{name}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn hash(path: &Path) -> String {
    hash_paths(&[path])
}

fn hash_paths(paths: &[&Path]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_colorhash"))
        .arg("-qc")
        .args(paths)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(stdout.lines().count(), 2);
    stdout.lines().last().unwrap().to_owned()
}

#[test]
fn tree_order_and_changes() {
    let a = Tree::new("a");
    let b = Tree::new("b");
    fs::create_dir_all(a.0.join("sub/deep")).unwrap();
    for tree in [&a, &b] {
        fs::write(tree.0.join(".hidden"), b"").unwrap();
        fs::create_dir_all(tree.0.join("sub/deep")).unwrap();
        fs::write(tree.0.join("sub/deep/data"), vec![0; 70000]).unwrap();
    }
    let original = hash(&a.0);
    assert_eq!(original, hash(&b.0));
    let data = b.0.join("sub/deep/data");
    let mut bytes = vec![0; 70000];
    bytes[69999] = 1;
    fs::write(&data, &bytes).unwrap();
    assert_ne!(original, hash(&b.0));
    bytes[69999] = 0;
    fs::write(&data, &bytes).unwrap();
    fs::create_dir(b.0.join("empty")).unwrap();
    assert_ne!(original, hash(&b.0));
    fs::remove_dir(b.0.join("empty")).unwrap();
    fs::rename(b.0.join(".hidden"), b.0.join("visible")).unwrap();
    assert_ne!(original, hash(&b.0));
    fs::rename(b.0.join("visible"), b.0.join(".hidden")).unwrap();
    assert_eq!(original, hash(&b.0));
}

#[test]
fn empty_tree_and_raw_files() {
    let tree = Tree::new("empty");
    let empty = hash(&tree.0);
    let file = tree.0.join("file");
    fs::write(&file, b"").unwrap();
    assert_ne!(empty, hash(&file));
    fs::write(&file, b"abc").unwrap();
    assert_eq!(hash(&file), blake3::hash(b"abc").to_hex().to_string());
}

#[cfg(unix)]
#[test]
fn links_are_not_followed() {
    use std::os::unix::fs::symlink;
    let tree = Tree::new("links");
    let link = tree.0.join("link");
    symlink(".", &link).unwrap();
    let first = hash(&tree.0);
    fs::remove_file(&link).unwrap();
    symlink("missing", &link).unwrap();
    assert_ne!(first, hash(&tree.0));
}

#[test]
fn missing_input_fails_without_a_hash() {
    let tree = Tree::new("missing");
    let output = Command::new(env!("CARGO_BIN_EXE_colorhash"))
        .arg("-qc")
        .arg(&tree.0)
        .arg(tree.0.join("absent"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("absent"));
}

#[test]
fn combined_paths_are_order_independent_and_include_every_input() {
    let tree = Tree::new("mixed");
    let dir = tree.0.join("docs");
    fs::create_dir(&dir).unwrap();
    let a = tree.0.join("a");
    let b = dir.join("b");
    fs::write(&a, "one").unwrap();
    fs::write(&b, "two").unwrap();
    let combined = hash_paths(&[&a, &dir]);
    assert_eq!(combined, hash_paths(&[&dir, &a]));
    assert_ne!(combined, hash_paths(&[&a, &dir, &a]));
    fs::write(&b, "changed").unwrap();
    assert_ne!(combined, hash_paths(&[&a, &dir]));
    fs::write(&b, "two").unwrap();
    fs::write(&a, "changed").unwrap();
    assert_ne!(combined, hash_paths(&[&a, &dir]));
}

#[test]
fn same_basename_and_distinct_file_boundaries() {
    let left = Tree::new("left");
    let right = Tree::new("right");
    let a = left.0.join("data");
    let b = right.0.join("data");
    fs::write(&a, "ab").unwrap();
    fs::write(&b, "c").unwrap();
    let first = hash_paths(&[&a, &b]);
    assert_eq!(first, hash_paths(&[&b, &a]));
    fs::write(&a, "a").unwrap();
    fs::write(&b, "bc").unwrap();
    assert_ne!(first, hash_paths(&[&a, &b]));
    assert_eq!(
        hash_paths(&[&left.0, &right.0]),
        hash_paths(&[&right.0, &left.0])
    );
}

fn run(paths: &[&Path], options: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_colorhash"))
        .arg("-qc")
        .args(options)
        .args(paths)
        .output()
        .unwrap()
}

#[test]
fn jobs_and_globs_match_a_filtered_tree() {
    let tree = Tree::new("globs");
    let dir = &tree.0;
    fs::create_dir(dir.join("nested")).unwrap();
    for i in 0..70 {
        fs::write(dir.join(format!("nested/{i}")), vec![i; 4096]).unwrap();
    }
    fs::write(dir.join("large"), vec![7; 2_100_000]).unwrap();
    fs::write(dir.join("keep.txt"), "keep").unwrap();
    let reference = run(&[dir], &["-j1"]);
    assert!(reference.status.success());
    fs::create_dir_all(dir.join("nested/cache/sub")).unwrap();
    for name in [
        "nested/cache/sub/file",
        "test.tmp",
        "nested/t.tmp",
        "nested/drop.txt",
    ] {
        fs::write(dir.join(name), "ignored").unwrap();
    }
    assert_ne!(reference.stdout, run(&[dir], &[]).stdout);
    for jobs in ["1", "4"] {
        let filtered = run(
            &[dir],
            &[
                "-j",
                jobs,
                "-x",
                "cache",
                "-x",
                "*.tmp",
                "--exclude",
                "nested/*.txt",
            ],
        );
        assert_eq!(filtered.stdout, reference.stdout);
    }
    assert!(!run(&[dir], &["-x", "["]).status.success());
}

#[test]
fn exports_match_terminal_and_preserve_existing_files() {
    let tree = Tree::new("export");
    let file = tree.0.join("file");
    fs::write(&file, "abc").unwrap();
    let png = tree.0.join("hash.png");
    let svg = tree.0.join("hash.svg");
    let opts = [
        "-o",
        png.to_str().unwrap(),
        "--export",
        svg.to_str().unwrap(),
    ];
    let output = run(&[&file], &opts);
    assert!(output.status.success());
    assert_eq!(output.stdout, format!("{}\n", hash(&file)).as_bytes());
    let reader = std::io::BufReader::new(fs::File::open(&png).unwrap());
    let mut decoder = png::Decoder::new(reader).read_info().unwrap();
    let mut pixels = vec![0; decoder.output_buffer_size().expect("valid PNG dimensions")];
    let info = decoder.next_frame(&mut pixels).unwrap();
    assert_eq!((info.width, info.height), (1024, 32));
    let xml = fs::read_to_string(&svg).unwrap();
    assert!(xml.starts_with("<svg ") && xml.ends_with("</svg>"));
    assert!(xml.contains("viewBox=\"0 0 1024 32\""));
    fs::write(&png, "existing").unwrap();
    assert!(run(&[&file], &opts).status.success());
    assert!(fs::read(&png).unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));
}

#[test]
fn quiet_only_hides_the_pattern_when_exporting() {
    let tree = Tree::new("quiet");
    let file = tree.0.join("file");
    fs::write(&file, "example").unwrap();
    let mut pattern = Vec::new();
    for (quiet, export) in [(true, false), (true, true), (false, true)] {
        let path = tree.0.join(format!("quiet-{quiet}.svg"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_colorhash"));
        if quiet {
            cmd.arg("--quiet");
        }
        if export {
            cmd.arg("--export").arg(&path);
        }
        let out = cmd.arg(&file).output().unwrap();
        assert!(out.status.success());
        if export {
            assert!(path.is_file());
        }
        if quiet && export {
            assert!(out.stdout.is_empty() && out.stderr.is_empty());
        } else if quiet {
            assert!(!out.stdout.is_empty());
            pattern = out.stdout;
        } else {
            assert!(out.stdout.ends_with(&pattern));
        }
    }
    for alg in ["sha256", "sha512"] {
        assert!(!run(&[&file], &["--algorithm", alg]).status.success());
    }
}
