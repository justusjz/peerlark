//! On Windows: the icon that Explorer and the Start menu show, in the
//! program as a resource. As a .res file, which the linker takes as it is,
//! drawn by the app's own code.

#[path = "src/icon.rs"]
mod icon;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const SIZES: [u32; 6] = [16, 24, 32, 48, 64, 256];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/icon.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = std::env::var("OUT_DIR").expect("set by cargo");
    let file = std::path::Path::new(&out).join("icon.res");
    std::fs::write(&file, resources()).expect("can't write the icon");
    println!("cargo:rustc-link-arg-bins={}", file.display());
}

/// The .res file: an empty resource first, as the format wants it, then the
/// pictures, and the group that says which sizes there are.
fn resources() -> Vec<u8> {
    let mut file = Vec::new();
    add(&mut file, 0, 0, &[]);
    let mut group = Vec::new();
    for word in [0, 1, SIZES.len() as u16] {
        group.extend(word.to_le_bytes());
    }
    for (id, size) in (1u16..).zip(SIZES) {
        let picture = picture(size);
        // 256 is 0 here
        group.extend([size as u8, size as u8, 0, 0]);
        // color planes and bits per pixel
        group.extend([1, 0, 32, 0]);
        group.extend((picture.len() as u32).to_le_bytes());
        group.extend(id.to_le_bytes());
        add(&mut file, RT_ICON, id, &picture);
    }
    add(&mut file, RT_GROUP_ICON, 1, &group);
    file
}

fn add(file: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    const HEADER: u32 = 32;
    file.extend((data.len() as u32).to_le_bytes());
    file.extend(HEADER.to_le_bytes());
    // numbers, not names
    for word in [0xffff, kind, 0xffff, id] {
        file.extend(word.to_le_bytes());
    }
    // versions, flags and language: none
    file.extend([0; 16]);
    file.extend(data);
    file.resize(file.len().next_multiple_of(4), 0);
}

/// A bitmap as icons have it: from below to the top, and then a mask of a
/// bit per pixel, empty, since the pixels have their transparency.
fn picture(size: u32) -> Vec<u8> {
    let mut data = Vec::new();
    // the height counts the mask, too
    for long in [40, size, 2 * size, 1 | 32 << 16, 0, 0, 0, 0, 0, 0] {
        data.extend(long.to_le_bytes());
    }
    let pixels = icon::draw(size, true);
    for row in pixels.chunks_exact(4 * size as usize).rev() {
        for pixel in row.as_chunks::<4>().0 {
            data.extend([pixel[2], pixel[1], pixel[0], pixel[3]]);
        }
    }
    let mask = (size.div_ceil(32) * 4 * size) as usize;
    data.resize(data.len() + mask, 0);
    data
}
