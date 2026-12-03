// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 FeroShell contributors

//! Paste and drop for programs that take files by path, such as coding
//! agents (Session › Coding agents › Paste and drop files: upload and
//! type the path, as in FeroSSH): an image on the clipboard, or files
//! pasted or dropped on a pane, go up to [`FOLDER`] in the host's home
//! folder and their paths are typed at the cursor, as one bracketed paste,
//! once every file is up.

use std::path::PathBuf;
use std::sync::Arc;

use crate::remote::RemoteSftp as Sftp;

/// Where pasted and dropped files go, under the host's home folder
/// (FeroSSH's folder, so both find each other's files).
pub const FOLDER: &str = ".cache/ferossh/paste";

/// The largest image turned into a PNG, in pixels (a 16K by 8K screen).
const MAX_PIXELS: u64 = 16_384 * 8_192;

/// Something to upload.
#[derive(Debug, Clone)]
pub enum Item {
    /// A local file.
    File(PathBuf),
    /// Bytes made here (a pasted image), with the name to give them.
    Bytes(String, Vec<u8>),
}

/// What an upload did: the server paths of the files that went up, and
/// what went wrong with the others.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Done {
    pub paths: Vec<String>,
    pub problems: Vec<String>,
}

/// The name for an image pasted now, in local time:
/// `image-20261118-171530.png`.
pub fn image_name_now() -> String {
    format!(
        "image-{}.png",
        jiff::ZonedDateTime::now().strftime("%Y%m%d-%H%M%S")
    )
}

/// `path` as a POSIX shell word: as it is when it holds only characters no
/// shell treats specially, else in single quotes.
pub fn quoted(path: &str) -> String {
    let plain = !path.is_empty()
        && path.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | ',' | ':' | '@')
        });
    if plain {
        return path.to_owned();
    }
    format!("'{}'", path.replace('\'', r"'\''"))
}

/// What is typed for uploaded files: each path quoted, a space after
/// each, the way a terminal types dropped files.
pub fn typed(paths: &[String]) -> String {
    paths.iter().map(|p| quoted(p) + " ").collect()
}

/// `name`, or `name (2).ext`, `name (3).ext`… for the first one not in
/// `taken` (which it is added to).
pub fn unique_name(name: &str, taken: &mut Vec<String>) -> String {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    let mut n = 1;
    let mut candidate = name.to_owned();
    while taken.contains(&candidate) {
        n += 1;
        candidate = format!("{stem} ({n}){ext}");
    }
    taken.push(candidate.clone());
    candidate
}

/// A safe server file name for local file `path`: its own name, without
/// path separators or control characters.
fn file_name(path: &std::path::Path) -> String {
    let name: String = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
        .chars()
        .map(|c| if c == '/' || c.is_control() { '_' } else { c })
        .collect();
    if name.is_empty() || name == "." || name == ".." {
        "file".to_owned()
    } else {
        name
    }
}

/// An 8-bit PNG of `rgba` (`w` by `h`, rows top first, not premultiplied),
/// keeping the alpha channel only when some pixel is not opaque.
///
/// # Errors
/// An image too large, or not `w` × `h` × 4 bytes.
pub fn encode_png(w: u32, h: u32, rgba: &[u8]) -> Result<Vec<u8>, String> {
    if w == 0 || h == 0 || u64::from(w) * u64::from(h) > MAX_PIXELS {
        return Err("The clipboard image is too large (or empty) to paste.".into());
    }
    let row = w as usize * 4;
    if rgba.len() != row * h as usize {
        return Err("The clipboard image could not be read.".into());
    }
    let alpha = rgba.as_chunks::<4>().0.iter().any(|p| p[3] != 255);
    let channels = if alpha { 4 } else { 3 };
    let mut raw = Vec::with_capacity((w as usize * channels + 1) * h as usize);
    for line in rgba.chunks_exact(row) {
        raw.push(0); // no filter
        for p in line.as_chunks::<4>().0 {
            raw.extend_from_slice(&p[..channels]);
        }
    }
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    // 8 bits; colour type 6 (RGBA) or 2 (RGB); deflate; no filter; no interlace.
    ihdr.extend_from_slice(&[8, if alpha { 6 } else { 2 }, 0, 0, 0]);
    let mut out = PNG_SIGNATURE.to_vec();
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(
        &mut out,
        b"IDAT",
        &miniz_oxide::deflate::compress_to_vec_zlib(&raw, 6),
    );
    chunk(&mut out, b"IEND", &[]);
    Ok(out)
}

const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&u32::try_from(data.len()).unwrap_or(u32::MAX).to_be_bytes());
    let start = out.len();
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let crc = crc32(&out[start..]);
    out.extend_from_slice(&crc.to_be_bytes());
}

/// The CRC-32 PNG chunks end with (the zlib/IEEE one).
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Upload `items` into [`FOLDER`] of the home folder `sftp` logs in to,
/// made when needed (readable by the user only); a name already there is
/// kept and the new file numbered. Folders are left out.
pub async fn upload(sftp: Arc<Sftp>, items: Vec<Item>) -> Done {
    let mut done = Done::default();
    let home = match sftp.canonicalize(".").await {
        Ok(h) => h.trim_end_matches('/').to_owned(),
        Err(e) => {
            done.problems
                .push(format!("the home folder could not be found ({e})"));
            return done;
        }
    };
    let dir = format!("{home}/{FOLDER}");
    let mut at = home.clone();
    for part in FOLDER.split('/') {
        at = format!("{at}/{part}");
        // There already, most of the time.
        let _ = sftp.mkdir(&at).await;
    }
    let _ = sftp.set_permissions(&dir, 0o700).await;
    let mut taken: Vec<String> = match sftp.list(&dir).await {
        Ok(entries) => entries.into_iter().map(|e| e.name).collect(),
        Err(e) => {
            done.problems
                .push(format!("{dir} could not be made or read ({e})"));
            return done;
        }
    };
    for item in items {
        let (name, result) = match item {
            Item::Bytes(name, bytes) => {
                let name = unique_name(&name, &mut taken);
                let path = format!("{dir}/{name}");
                let r = sftp
                    .upload(&mut bytes.as_slice(), &path, 0, &mut |_| true)
                    .await
                    .map_err(|e| e.to_string());
                (name, r.map(|_| path))
            }
            Item::File(local) => {
                let shown = local.display().to_string();
                match tokio::fs::metadata(&local).await {
                    Ok(m) if m.is_dir() => {
                        done.problems.push(format!(
                            "{shown} is a folder: use File transfer for folders"
                        ));
                        continue;
                    }
                    Err(e) => {
                        done.problems.push(format!("{shown}: {e}"));
                        continue;
                    }
                    Ok(_) => {}
                }
                let name = unique_name(&file_name(&local), &mut taken);
                let path = format!("{dir}/{name}");
                let r = match tokio::fs::File::open(&local).await {
                    Ok(mut f) => sftp
                        .upload(&mut f, &path, 0, &mut |_| true)
                        .await
                        .map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                };
                (shown, r.map(|_| path))
            }
        };
        match result {
            Ok(path) => done.paths.push(path),
            Err(e) => done.problems.push(format!("{name}: {e}")),
        }
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_typed_paths() {
        let name = image_name_now();
        assert_eq!(name.len(), "image-20261118-070509.png".len(), "{name}");
        assert!(
            name.starts_with("image-20") && name.ends_with(".png"),
            "{name}"
        );
        assert_eq!(
            quoted("/home/me/.cache/ferossh/paste/image-20261118-070509.png"),
            "/home/me/.cache/ferossh/paste/image-20261118-070509.png"
        );
        assert_eq!(quoted("/h/shot (2).png"), "'/h/shot (2).png'");
        assert_eq!(quoted("/h/it's $HOME"), r"'/h/it'\''s $HOME'");
        assert_eq!(quoted(""), "''");
        assert_eq!(typed(&["/a".into(), "/b c".into()]), "/a '/b c' ");
        assert_eq!(file_name(std::path::Path::new("/x/notes.md")), "notes.md");
        assert_eq!(file_name(std::path::Path::new("/")), "file");
    }

    #[test]
    fn taken_names_are_numbered() {
        let mut taken = vec!["image.png".to_owned(), "image (2).png".to_owned()];
        assert_eq!(unique_name("image.png", &mut taken), "image (3).png");
        assert_eq!(unique_name("image.png", &mut taken), "image (4).png");
        assert_eq!(unique_name("notes", &mut taken), "notes");
        assert_eq!(unique_name("notes", &mut taken), "notes (2)");
        assert_eq!(unique_name(".bashrc", &mut taken), ".bashrc");
        assert_eq!(unique_name(".bashrc", &mut taken), ".bashrc (2)");
    }

    #[test]
    fn crc_matches_the_known_value() {
        assert_eq!(crc32(b"IEND"), 0xae42_6082);
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    /// The IHDR fields and the unfiltered rows of a PNG this module wrote.
    fn decode(png: &[u8]) -> (u32, u32, u8, Vec<u8>) {
        assert!(png.starts_with(&PNG_SIGNATURE));
        let mut at = 8;
        let (mut w, mut h, mut kind, mut idat) = (0, 0, 0, Vec::new());
        while at + 8 <= png.len() {
            let len = u32::from_be_bytes(png[at..at + 4].try_into().unwrap()) as usize;
            let tag = &png[at + 4..at + 8];
            let body = &png[at + 8..at + 8 + len];
            let crc = &png[at + 8 + len..at + 12 + len];
            assert_eq!(crc, crc32(&png[at + 4..at + 8 + len]).to_be_bytes());
            match tag {
                b"IHDR" => {
                    w = u32::from_be_bytes(body[..4].try_into().unwrap());
                    h = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    kind = body[9];
                }
                b"IDAT" => idat.extend_from_slice(body),
                _ => {}
            }
            at += 12 + len;
        }
        let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&idat).unwrap();
        (w, h, kind, raw)
    }

    #[test]
    fn images_become_pngs_with_alpha_only_when_used() {
        let opaque = [255, 0, 0, 255, 0, 255, 0, 255];
        let (w, h, kind, raw) = decode(&encode_png(2, 1, &opaque).unwrap());
        assert_eq!((w, h, kind), (2, 1, 2));
        assert_eq!(raw, [0, 255, 0, 0, 0, 255, 0]);
        let see_through = [1, 2, 3, 128, 4, 5, 6, 255];
        let (_, _, kind, raw) = decode(&encode_png(1, 2, &see_through).unwrap());
        assert_eq!(kind, 6);
        assert_eq!(raw, [0, 1, 2, 3, 128, 0, 4, 5, 6, 255]);
        assert!(encode_png(0, 1, &[]).is_err());
        assert!(encode_png(2, 2, &[0; 4]).is_err());
        assert!(encode_png(100_000, 100_000, &[]).is_err());
    }
}
