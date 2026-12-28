use crate::{ColorScheme, nibbles};
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

// Same order as BLOCKS. Bits 0..3 select upper left, upper right,
// lower left and lower right. Rectangles need no installed font.
const MASKS: [u8; 16] = [0, 8, 4, 1, 2, 10, 6, 12, 9, 5, 3, 11, 13, 7, 14, 15];
const W: usize = 8;
const H: usize = 16;

pub fn save(path: &Path, hash: &[u8], colors: &ColorScheme) -> io::Result<()> {
    let width = hash.len() * 4 * W;
    let height = 2 * H;
    let fg = [colors.0, colors.1, colors.2];
    let bg = [colors.3, colors.4, colors.5];
    let mut cells = Vec::new();
    for (i, n) in nibbles(hash).enumerate() {
        for bit in 0..4 {
            if MASKS[n] & (1 << bit) != 0 {
                cells.push(((2 * i + bit % 2) * W, bit / 2 * H));
            }
        }
    }
    let ext = path.extension().unwrap_or_default().to_ascii_lowercase();
    let mut output = Vec::new();
    if ext == "png" {
        let mut pixels = vec![bg; width * height];
        for (x, y) in cells {
            for row in y..y + H {
                let start = row * width + x;
                pixels[start..start + W].fill(fg);
            }
        }
        let mut encoder = png::Encoder::new(&mut output, width as u32, height as u32);
        encoder.set_color(png::ColorType::Rgb);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header()?;
        writer.write_image_data(pixels.as_flattened())?;
        writer.finish()?;
    } else if ext == "svg" {
        let rgb = |[r, g, b]: [u8; 3]| format!("rgb({r},{g},{b})");
        let mut svg = format!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" shape-rendering="crispEdges"><rect width="{width}" height="{height}" fill="{}"/><g fill="{}">"#,
            rgb(bg),
            rgb(fg)
        );
        for (x, y) in cells {
            write!(svg, r#"<rect x="{x}" y="{y}" width="{W}" height="{H}"/>"#).unwrap();
        }
        svg.push_str("</g></svg>");
        output = svg.into_bytes();
    } else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected .png or .svg",
        ));
    }
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)?
        .write_all(&output)
}
