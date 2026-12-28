use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use rayon::prelude::*;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

fn at(path: &Path) -> impl FnOnce(io::Error) -> io::Error + '_ {
    move |err| io::Error::new(err.kind(), format!("{}: {err}", path.display()))
}

fn field(bytes: &[u8], update: &mut impl FnMut(&[u8])) {
    update(&(bytes.len() as u64).to_le_bytes());
    update(bytes);
}

// Sort by name, type and digest so even inputs with identical basenames
// combine in a stable order. Each argument contributes exactly one record.
pub fn digest(paths: &[PathBuf], excludes: &GlobSet) -> io::Result<[u8; 32]> {
    let mut records = Vec::with_capacity(paths.len());
    let mut buffer = vec![0; 1024 * 1024];
    for path in paths {
        let mut hasher = blake3::Hasher::new();
        let kind = feed(path, excludes, &mut buffer, |bytes| {
            if bytes.len() >= 128 * 1024 {
                hasher.update_rayon(bytes);
            } else {
                hasher.update(bytes);
            }
        })?;
        let hash = *hasher.finalize().as_bytes();
        if paths.len() == 1 {
            return Ok(hash);
        }
        let name = path.file_name().unwrap_or_default().as_encoded_bytes();
        records.push((name, kind, hash));
    }

    records.sort_unstable();
    let mut combined = blake3::Hasher::new();
    let mut write = |bytes: &[u8]| {
        combined.update(bytes);
    };
    write(b"colorhash-paths\0v1\0");
    write(&(records.len() as u64).to_le_bytes());
    for (name, kind, hash) in records {
        field(name, &mut write);
        write(&[kind]);
        field(&hash, &mut write);
    }
    Ok(*combined.finalize().as_bytes())
}

pub fn exclusions(patterns: &[String]) -> Result<GlobSet, globset::Error> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let glob = if pattern.contains('/') {
            pattern.clone()
        } else {
            format!("**/{pattern}")
        };
        builder.add(GlobBuilder::new(&glob).literal_separator(true).build()?);
    }
    builder.build()
}

// Collect a bounded window of the preorder stream. Workers read files
// independently, then the digest consumes the records in traversal order.
struct Record {
    header: Vec<u8>,
    file: Option<(PathBuf, u64)>,
}

const SMALL: u64 = 256 * 1024;
const BATCH: usize = 32;

fn read_file(
    path: &Path,
    expected: Option<u64>,
    buffer: &mut [u8],
    mut write: impl FnMut(&[u8]),
) -> io::Result<()> {
    let mut file = File::open(path)?;
    let mut total = 0u64;
    loop {
        let count = match file.read(buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        total += count as u64;
        if expected.is_some_and(|size| total > size) {
            return Err(io::Error::other("file size changed while hashing"));
        }
        write(&buffer[..count]);
    }
    if expected.is_some_and(|size| total != size) {
        return Err(io::Error::other("file size changed while hashing"));
    }
    Ok(())
}

fn flush(
    batch: &mut Vec<Record>,
    buffer: &mut [u8],
    update: &mut impl FnMut(&[u8]),
) -> io::Result<()> {
    batch
        .par_iter_mut()
        .try_for_each(|record| -> io::Result<()> {
            if let Some((path, size)) = record.file.as_ref().filter(|(_, size)| *size <= SMALL) {
                record.header.reserve(*size as usize);
                read_file(path, Some(*size), &mut [0; 16384], |bytes| {
                    record.header.extend_from_slice(bytes)
                })
                .map_err(at(path))?;
                record.file = None;
            }
            Ok(())
        })?;
    for record in batch.drain(..) {
        update(&record.header);
        if let Some((path, size)) = record.file {
            read_file(&path, Some(size), buffer, &mut *update).map_err(at(&path))?;
        }
    }
    Ok(())
}

fn feed(
    root: &Path,
    excludes: &GlobSet,
    buffer: &mut [u8],
    mut update: impl FnMut(&[u8]),
) -> io::Result<u8> {
    let root_meta = fs::metadata(root).map_err(at(root))?;
    if root_meta.is_file() {
        read_file(root, None, buffer, update).map_err(at(root))?;
        return Ok(b'F');
    }
    if !root_meta.is_dir() {
        return Err(at(root)(io::Error::other("unsupported file type")));
    }
    update(b"colorhash-tree\0v1\0");
    let mut pending = vec![root.to_owned()];
    let mut batch = Vec::with_capacity(BATCH);
    while let Some(path) = pending.pop() {
        let mut header = Vec::new();
        let mut file = None;
        let metadata = if path == root {
            root_meta.clone()
        } else {
            field(path.file_name().unwrap().as_encoded_bytes(), &mut |b| {
                header.extend_from_slice(b)
            });
            fs::symlink_metadata(&path).map_err(at(&path))?
        };
        if metadata.is_dir() {
            let mut names = Vec::new();
            for entry in fs::read_dir(&path).map_err(at(&path))? {
                let name = entry.map_err(at(&path))?.file_name();
                if excludes.is_empty()
                    || !excludes.is_match(path.strip_prefix(root).unwrap().join(&name))
                {
                    names.push(name);
                }
            }
            names.sort_unstable_by(|a, b| a.as_encoded_bytes().cmp(b.as_encoded_bytes()));
            header.push(b'D');
            header.extend_from_slice(&(names.len() as u64).to_le_bytes());
            pending.extend(names.into_iter().rev().map(|name| path.join(name)));
        } else if metadata.is_file() {
            header.push(b'F');
            header.extend_from_slice(&metadata.len().to_le_bytes());
            file = Some((path, metadata.len()));
        } else if metadata.is_symlink() {
            header.push(b'L');
            let target = fs::read_link(&path).map_err(at(&path))?;
            field(target.as_os_str().as_encoded_bytes(), &mut |b| {
                header.extend_from_slice(b)
            });
        } else {
            return Err(at(&path)(io::Error::other("unsupported file type")));
        }
        batch.push(Record { header, file });
        if batch.len() == BATCH {
            flush(&mut batch, buffer, &mut update)?;
        }
    }
    flush(&mut batch, buffer, &mut update)?;
    Ok(b'D')
}
