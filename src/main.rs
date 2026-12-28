use clap::Parser;
use colorful::Colorful;
use spinoff::{Color, Spinner, spinners};
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

mod export;
mod input;

struct ColorScheme(u8, u8, u8, u8, u8, u8);

const COLOR_SCHEMES: [ColorScheme; 16] = [
    ColorScheme(32, 0, 224, 223, 255, 31),
    ColorScheme(254, 24, 0, 254, 255, 0),
    ColorScheme(0, 240, 240, 255, 15, 15),
    ColorScheme(32, 0, 224, 0, 255, 255),
    ColorScheme(124, 31, 248, 248, 124, 31),
    ColorScheme(32, 128, 32, 223, 127, 223),
    ColorScheme(248, 0, 0, 0, 248, 0),
    ColorScheme(192, 16, 192, 192, 192, 192),
    ColorScheme(127, 254, 127, 128, 1, 128),
    ColorScheme(240, 64, 160, 15, 0, 160),
    ColorScheme(192, 248, 0, 248, 64, 192),
    ColorScheme(0, 128, 240, 255, 0, 0),
    ColorScheme(248, 93, 0, 64, 93, 93),
    ColorScheme(64, 0, 0, 0, 191, 191),
    ColorScheme(128, 24, 0, 0, 128, 255),
    ColorScheme(64, 208, 0, 64, 64, 255),
];

#[derive(Parser)]
#[command(version, about)]
struct Args {
    /// Combine files and directory trees into one hash (any order)
    #[arg(required = true, value_name = "PATH")]
    paths: Vec<PathBuf>,

    /// Exclude matching entries under each directory (repeatable)
    #[arg(short = 'x', long, value_name = "GLOB")]
    exclude: Vec<String>,

    /// Write a new .png or .svg file (repeatable)
    #[arg(short = 'o', long, value_name = "FILE")]
    export: Vec<PathBuf>,

    /// Number of worker threads (default: available parallelism)
    #[arg(short, long, value_parser = clap::value_parser!(u16).range(1..=256))]
    jobs: Option<u16>,

    /// Also print the hexadecimal digest
    #[arg(short, long)]
    code: bool,

    /// Hide the spinner and suppress the color pattern when exporting
    #[arg(short, long)]
    quiet: bool,
}

fn main() -> ExitCode {
    if let Err(error) = run(Args::parse()) {
        eprintln!("colorhash: {error}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let excludes = input::exclusions(&args.exclude)?;
    if let Some(n) = args.jobs {
        rayon::ThreadPoolBuilder::new()
            .num_threads(n.into())
            .build_global()?;
    }
    let spinner =
        (!args.quiet).then(|| Spinner::new(spinners::Dots, "Calculating hash...", Color::Green));
    let result = input::digest(&args.paths, &excludes);
    if let Some(mut spinner) = spinner {
        spinner.clear();
    }
    let hash = result?;
    let colors =
        &COLOR_SCHEMES[hash.iter().map(|&x| x as usize).sum::<usize>() % COLOR_SCHEMES.len()];
    for path in &args.export {
        export::save(path, &hash, colors)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
    }
    if !args.quiet || args.export.is_empty() {
        let blocks: String = nibbles(&hash).map(|i| BLOCKS[i]).collect();
        println!(
            "{}",
            blocks
                .rgb(colors.0, colors.1, colors.2)
                .bg_rgb(colors.3, colors.4, colors.5)
        );
    }
    if args.code {
        for byte in hash {
            print!("{byte:02x}");
        }
        println!();
    }
    Ok(())
}

const BLOCKS: [char; 16] = [
    ' ', '▗', '▖', '▘', '▝', '▐', '▞', '▄', '▚', '▌', '▀', '▜', '▙', '▛', '▟', '█',
];

fn nibbles(hash: &[u8]) -> impl Iterator<Item = usize> + '_ {
    hash.iter()
        .flat_map(|&x| [(x >> 4) as usize, (x & 15) as usize])
}
