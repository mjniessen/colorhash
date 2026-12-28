# colorhash

Turn a file, a directory tree, or a selection of paths into one colored block pattern. Use the pattern for a quick visual check, print the full BLAKE3 digest for an exact comparison, or save the pattern as a PNG or SVG.

## Install from source

With Rust and Cargo installed, run this from the directory containing `Cargo.toml`.

```sh
cargo install --path . --locked
colorhash --version
```

To run without installing, use `cargo build --release --locked` and replace `colorhash` in the examples with `./target/release/colorhash`. The examples use a Unix shell.

## Try it in a minute

In an empty directory, create a small file and print its pattern and digest.

```sh
printf 'abc' > sample.txt
colorhash -qc sample.txt
```

The first line contains colored blocks. The second line should be

```text
6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85
```

Now run `printf 'd' >> sample.txt` and repeat the command. Even a one-byte change produces a different fingerprint. If the blocks look misaligned, try a monospaced font with Unicode block characters and a terminal that supports 24-bit color.

## Compare a directory with its backup

**Run colorhash separately for each copy.** Passing both directories to one command produces a single combined fingerprint.

```sh
colorhash -qc ./photos
colorhash -qc "/mnt/backup/My Photos"
```

Compare the two hexadecimal lines. The top-level directory names can differ. Use the same exclusions for both runs and keep the files unchanged while hashing.

For a scripted check in Bash, enable `pipefail` so a read error stops the comparison.

```bash
set -eo pipefail
original=$(colorhash -qc ./photos | tail -n 1)
backup=$(colorhash -qc "/mnt/backup/My Photos" | tail -n 1)
if [[ "$original" == "$backup" ]]; then
    echo "Match"
else
    echo "Different" >&2
    exit 1
fi
```

## Generate one fingerprint for a project

From the project root, choose the paths that belong in the fingerprint.

```sh
colorhash src tests Cargo.toml Cargo.lock
```

Or scan the whole tree and skip version control files, build output, and logs.

```sh
colorhash -x '.git' -x 'target' -x '*.log' .
```

Quote patterns so your shell passes them to colorhash unchanged. Each `-x` adds a case-sensitive exclusion. Patterns apply to entries below each input directory. Explicit command-line paths are always included.

| Pattern | What it skips |
| --- | --- |
| `'*.tmp'` | Files or directories ending in `.tmp` at any depth |
| `'node_modules'` | Every entry named `node_modules`, including its entire subtree |
| `'src/*.bak'` | Backup entries directly inside the root's `src` directory |
| `'docs/**/drafts'` | Any `drafts` entry under `docs`, including `docs/drafts` |

A pattern without a slash matches names anywhere in the tree. A pattern with a slash starts at the input directory. Use `*` within one path component and `**` to span levels.

## Export images

The filename extension selects the format. PNG works well in messages. SVG scales cleanly in documentation and needs no special font.

```sh
# Save both formats and show the pattern in the terminal.
colorhash -o photos.png -o photos.svg ./photos

# Save an image silently.
colorhash --quiet --export backup.svg ./photos

# Save an image and write only the hexadecimal digest to a text file.
colorhash -qc -o snapshot.png ./photos > snapshot.txt
```

Use a fresh filename in an existing directory. Keep images and redirected output outside the tree being hashed, or exclude them. Otherwise, a later run can include the previous output in its fingerprint.

## What changes the result?

| Input | What counts |
| --- | --- |
| One file | Raw file bytes. Renaming the file leaves the digest unchanged. |
| One directory | Relative names, entry types, contents, hidden entries, empty directories, and stored link targets. The root name and location are ignored. |
| Multiple paths | Each argument's final name, type, and individual digest. Argument order is ignored. Repeated and overlapping paths count separately. |

Timestamps, ownership, permissions, and worker count do not affect the digest. A symbolic link given directly on the command line is followed. Inside a directory, colorhash records the link target without following it, so broken links and link loops are supported.

A missing or unreadable input, an unsupported entry such as a socket, or a failed export produces an error and a nonzero exit status. Quiet mode keeps errors visible.

## Command reference

```text
colorhash [OPTIONS] <PATH>...
```

| Option | Effect |
| --- | --- |
| `-c`, `--code` | Print the 64-character hexadecimal digest. |
| `-q`, `--quiet` | Hide the spinner. During export, also hide the terminal pattern. |
| `-o`, `--export FILE` | Save a PNG or SVG. Repeat for multiple images. |
| `-x`, `--exclude GLOB` | Skip matching entries during traversal. Repeat for multiple patterns. |
| `-j`, `--jobs N` | Set 1–256 worker threads. Defaults to available parallelism. |
| `-h`, `--help` | Show usage and options. |
| `-V`, `--version` | Print the version. |

Use `colorhash -j 4 ./photos` to limit parallel work or `colorhash -j 1 ./photos` for serial processing. Use `colorhash -- -report.txt` for a filename starting with a dash.

<details>
<summary>Technical reference for reproducing directory and multiple-path digests</summary>

## Directory format v1

BLAKE3 hashes a stream starting with `colorhash-tree\0v1\0`
(where `\0` means a zero byte), followed by the root directory record.
Counts and byte lengths are unsigned 64-bit little-endian integers.
Each directory record contains ASCII `D`, the entry count, then each child's
length-prefixed name and record, sorted by name bytes. A file record contains
ASCII `F` and length-prefixed contents. A link record contains ASCII `L` and
the length-prefixed target. Names and targets use Rust's
`OsStr::as_encoded_bytes` (raw bytes on Unix). Non-Unicode names and link
targets can be platform dependent.

## Multiple paths

Pass any mix of files and directories for one result. Argument order and
parent directories are ignored. Each input contributes its final name, type,
and standalone digest. Paths without a final name (such as `.` or `/`) use
an empty name. Repeated and overlapping paths count separately. A failure
on any path stops the command without printing a hash. Single-path results
are unchanged.

For two or more paths, BLAKE3 hashes `colorhash-paths\0v1\0`,
the argument count, then records sorted by the byte tuple (name, type, digest).
Each record contains a length-prefixed name, ASCII `F` or `D`, and the
length-prefixed binary digest. Lengths and counts use the directory encoding.

</details>
