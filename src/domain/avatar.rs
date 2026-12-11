use crate::domain::errors::DomainError;

/// Maximum accepted & persisted avatar payload size (512 KiB).
/// Mirrors `MAX_AVATAR_BYTES` in `formal/gift_protocol_proofs.rs`.
pub const MAX_AVATAR_BYTES: usize = 512 * 1024;

/// Minimum allowed avatar width or height in pixels.
pub const MIN_AVATAR_DIMENSION: u32 = 1;

/// Maximum allowed avatar width or height in pixels (prevents decompression bombs).
/// Mirrors `MAX_AVATAR_DIM` in `formal/gift_protocol_proofs.rs`.
pub const MAX_AVATAR_DIMENSION: u32 = 2048;

/// Global small-disk quota cap for avatar files on Fly.io persistent volumes.
pub const MAX_TOTAL_AVATARS: usize = 2_000;
pub const MAX_AVATAR_STORAGE_BYTES: u64 = 200 * 1024 * 1024; // 200 MiB

const MAX_PNG_CHUNKS: usize = 1024;
const MAX_JPEG_SEGMENTS: usize = 1024;
const MAX_WEBP_CHUNKS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AvatarFormat {
    Png,
    Jpeg,
    Webp,
}

impl AvatarFormat {
    pub const fn mime_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }

    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Webp => "webp",
        }
    }

    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext {
            "png" => Some(Self::Png),
            "jpg" => Some(Self::Jpeg),
            "webp" => Some(Self::Webp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SanitizedAvatar {
    pub format: AvatarFormat,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
}

/// Strictly validates an uploaded avatar payload using magic bytes + full structural parsing,
/// rejects SVG/HTML/GIF/APNG/animated WebP/decompression bombs/trailing polyglot bytes, and
/// rebuilds the image keeping only allowlisted pixel chunks (stripping 100% of EXIF, GPS, XMP,
/// IPTC, ICC, COM, tEXt, zTXt, iTXt, eXIf, tIME, and pHYs metadata).
pub fn validate_and_strip_avatar(raw: &[u8]) -> Result<SanitizedAvatar, DomainError> {
    if raw.is_empty() {
        return Err(DomainError::ValidationError(
            "Avatar image must not be empty.".to_owned(),
        ));
    }
    if raw.len() > MAX_AVATAR_BYTES {
        return Err(DomainError::ValidationError(
            "Avatar image must be at most 512 KiB.".to_owned(),
        ));
    }

    let sanitized = if raw.starts_with(b"\x89PNG\r\n\x1a\n") {
        sanitize_png(raw)?
    } else if raw.starts_with(&[0xFF, 0xD8, 0xFF]) {
        sanitize_jpeg(raw)?
    } else if raw.len() >= 12 && &raw[0..4] == b"RIFF" && &raw[8..12] == b"WEBP" {
        sanitize_webp(raw)?
    } else {
        return Err(DomainError::ValidationError(
            "Unsupported image format. Please upload a PNG, JPEG, or WebP image.".to_owned(),
        ));
    };

    if sanitized.bytes.is_empty() || sanitized.bytes.len() > MAX_AVATAR_BYTES {
        return Err(DomainError::ValidationError(format!(
            "Avatar image must be at most {} KiB.",
            MAX_AVATAR_BYTES / 1024
        )));
    }
    Ok(sanitized)
}

/// Validates an optional client-supplied `Content-Type` header before reading/parsing.
/// Magic bytes always remain the source of truth; this simply rejects obviously dangerous types.
pub fn validate_avatar_content_type_header(content_type: Option<&str>) -> Result<(), DomainError> {
    let Some(raw) = content_type else {
        return Ok(());
    };
    let media_type = raw
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type.is_empty()
        || matches!(
            media_type.as_str(),
            "image/png" | "image/jpeg" | "image/webp" | "application/octet-stream"
        )
    {
        Ok(())
    } else {
        Err(DomainError::ValidationError(
            "Unsupported image format. Please upload a PNG, JPEG, or WebP image.".to_owned(),
        ))
    }
}

fn validate_dimensions(width: u32, height: u32) -> Result<(), DomainError> {
    if !(MIN_AVATAR_DIMENSION..=MAX_AVATAR_DIMENSION).contains(&width)
        || !(MIN_AVATAR_DIMENSION..=MAX_AVATAR_DIMENSION).contains(&height)
    {
        return Err(DomainError::ValidationError(format!(
            "Avatar dimensions must be between {MIN_AVATAR_DIMENSION}x{MIN_AVATAR_DIMENSION} and {MAX_AVATAR_DIMENSION}x{MAX_AVATAR_DIMENSION} pixels."
        )));
    }
    Ok(())
}

// ============================================================================
// PNG Structural Validator & Metadata Stripper
// ============================================================================

fn crc32_ieee(type_bytes: &[u8; 4], data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in type_bytes.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn is_valid_png_color_depth(color_type: u8, bit_depth: u8) -> bool {
    match color_type {
        0 => matches!(bit_depth, 1 | 2 | 4 | 8 | 16),
        2 | 4 | 6 => matches!(bit_depth, 8 | 16),
        3 => matches!(bit_depth, 1 | 2 | 4 | 8),
        _ => false,
    }
}

fn sanitize_png(raw: &[u8]) -> Result<SanitizedAvatar, DomainError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    let mut pos: usize = 8;
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(PNG_SIG);

    let mut chunks_seen: usize = 0;
    let mut width: u32 = 0;
    let mut height: u32 = 0;
    let mut bit_depth: u8 = 0;
    let mut color_type: u8 = 0;
    let mut plte_entries: usize = 0;
    let mut seen_ihdr = false;
    let mut seen_plte = false;
    let mut seen_srgb = false;
    let mut seen_gama = false;
    let mut seen_chrm = false;
    let mut seen_bkgd = false;
    let mut seen_trns = false;
    let mut seen_idat = false;
    let mut idat_finished = false;
    let mut total_idat_bytes: usize = 0;
    let mut seen_iend = false;

    while pos < raw.len() {
        chunks_seen += 1;
        if chunks_seen > MAX_PNG_CHUNKS {
            return Err(DomainError::ValidationError(
                "PNG avatar contains too many chunks.".to_owned(),
            ));
        }
        if seen_iend {
            return Err(DomainError::ValidationError(
                "PNG avatar contains unexpected trailing data after IEND.".to_owned(),
            ));
        }

        let header_end = pos.checked_add(8).ok_or_else(invalid_png)?;
        if header_end > raw.len() {
            return Err(invalid_png());
        }
        let chunk_len_u32 = u32::from_be_bytes([raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]]);
        if chunk_len_u32 > 0x7FFF_FFFF {
            return Err(invalid_png());
        }
        let chunk_len = chunk_len_u32 as usize;
        let chunk_type: [u8; 4] = [raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]];

        let data_start = header_end;
        let data_end = data_start.checked_add(chunk_len).ok_or_else(invalid_png)?;
        let crc_end = data_end.checked_add(4).ok_or_else(invalid_png)?;
        if crc_end > raw.len() {
            return Err(invalid_png());
        }

        let data = &raw[data_start..data_end];
        let expected_crc = u32::from_be_bytes([
            raw[data_end],
            raw[data_end + 1],
            raw[data_end + 2],
            raw[data_end + 3],
        ]);
        if crc32_ieee(&chunk_type, data) != expected_crc {
            return Err(DomainError::ValidationError(
                "PNG avatar failed CRC integrity verification.".to_owned(),
            ));
        }

        let is_critical = (chunk_type[0] & 0x20) == 0;
        let keep = match &chunk_type {
            b"IHDR" => {
                if seen_ihdr || chunks_seen != 1 || chunk_len != 13 {
                    return Err(invalid_png());
                }
                width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                validate_dimensions(width, height)?;
                bit_depth = data[8];
                color_type = data[9];
                let compression = data[10];
                let filter = data[11];
                let interlace = data[12];
                if !is_valid_png_color_depth(color_type, bit_depth)
                    || compression != 0
                    || filter != 0
                    || interlace > 1
                {
                    return Err(invalid_png());
                }
                seen_ihdr = true;
                true
            }
            b"PLTE" => {
                if !seen_ihdr
                    || seen_idat
                    || seen_plte
                    || !matches!(color_type, 2 | 3 | 6)
                    || !(3..=768).contains(&chunk_len)
                    || !chunk_len.is_multiple_of(3)
                {
                    return Err(invalid_png());
                }
                let entries = chunk_len / 3;
                if color_type == 3 && entries > (1usize << bit_depth) {
                    return Err(invalid_png());
                }
                plte_entries = entries;
                seen_plte = true;
                true
            }
            b"IDAT" => {
                if !seen_ihdr || idat_finished {
                    return Err(invalid_png());
                }
                if color_type == 3 && !seen_plte {
                    return Err(invalid_png());
                }
                seen_idat = true;
                total_idat_bytes = total_idat_bytes.saturating_add(chunk_len);
                true
            }
            b"IEND" => {
                if !seen_ihdr || !seen_idat || total_idat_bytes == 0 || chunk_len != 0 {
                    return Err(invalid_png());
                }
                seen_iend = true;
                true
            }
            b"acTL" | b"fcTL" | b"fdAT" => {
                return Err(DomainError::ValidationError(
                    "Animated PNG avatars are not supported.".to_owned(),
                ));
            }
            b"sRGB" => {
                if !seen_ihdr || seen_idat || seen_srgb || chunk_len != 1 || data[0] > 3 {
                    return Err(invalid_png());
                }
                seen_srgb = true;
                true
            }
            b"gAMA" => {
                if !seen_ihdr || seen_idat || seen_gama || chunk_len != 4 {
                    return Err(invalid_png());
                }
                seen_gama = true;
                true
            }
            b"cHRM" => {
                if !seen_ihdr || seen_idat || seen_chrm || chunk_len != 32 {
                    return Err(invalid_png());
                }
                seen_chrm = true;
                true
            }
            b"bKGD" => {
                if !seen_ihdr || seen_idat || seen_bkgd {
                    return Err(invalid_png());
                }
                let valid_bkgd = match color_type {
                    0 | 4 => chunk_len == 2,
                    2 | 6 => chunk_len == 6,
                    3 => seen_plte && chunk_len == 1 && usize::from(data[0]) < plte_entries,
                    _ => false,
                };
                if !valid_bkgd {
                    return Err(invalid_png());
                }
                seen_bkgd = true;
                true
            }
            b"tRNS" => {
                if !seen_ihdr || seen_idat || seen_trns {
                    return Err(invalid_png());
                }
                let valid_trns = match color_type {
                    0 => chunk_len == 2,
                    2 => chunk_len == 6,
                    3 => seen_plte && (1..=plte_entries).contains(&chunk_len),
                    _ => false,
                };
                if !valid_trns {
                    return Err(invalid_png());
                }
                seen_trns = true;
                true
            }
            _ => {
                if !seen_ihdr {
                    return Err(invalid_png());
                }
                if is_critical {
                    return Err(DomainError::ValidationError(
                        "PNG avatar contains an unsupported critical chunk.".to_owned(),
                    ));
                }
                if seen_idat {
                    idat_finished = true;
                }
                // Strip ancillary metadata chunks: eXIf, tEXt, zTXt, iTXt, tIME, pHYs, iCCP, etc.
                false
            }
        };

        if keep {
            out.extend_from_slice(&raw[pos..crc_end]);
        }
        pos = crc_end;
    }

    if !seen_ihdr || !seen_idat || total_idat_bytes == 0 || !seen_iend || pos != raw.len() {
        return Err(invalid_png());
    }

    Ok(SanitizedAvatar {
        format: AvatarFormat::Png,
        width,
        height,
        bytes: out,
    })
}

fn invalid_png() -> DomainError {
    DomainError::ValidationError("Invalid or corrupted PNG avatar image.".to_owned())
}

// ============================================================================
// JPEG Structural Validator & EXIF/GPS/XMP/COM Stripper
// ============================================================================

/// Canonical 16-byte thumbnail-free JFIF APP0 header.
const CANONICAL_JFIF_APP0: [u8; 18] = [
    0xFF, 0xE0, 0x00, 0x10, b'J', b'F', b'I', b'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00,
    0x01, 0x00, 0x00,
];

fn sanitize_jpeg(raw: &[u8]) -> Result<SanitizedAvatar, DomainError> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return Err(invalid_jpeg());
    }

    let mut pos: usize = 2;
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut segments_seen: usize = 0;
    let mut width: u32 = 0;
    let mut height: u32 = 0;
    let mut sof_components: usize = 0;
    let mut seen_sof = false;
    let mut seen_sos = false;
    let mut emitted_jfif = false;

    loop {
        segments_seen += 1;
        if segments_seen > MAX_JPEG_SEGMENTS {
            return Err(DomainError::ValidationError(
                "JPEG avatar contains too many segments.".to_owned(),
            ));
        }

        if pos >= raw.len() || raw[pos] != 0xFF {
            return Err(invalid_jpeg());
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            return Err(invalid_jpeg());
        }
        let marker = raw[pos];
        pos += 1;

        match marker {
            // Invalid / forbidden top-level markers
            0x00 | 0xD8 | 0xD0..=0xD7 => return Err(invalid_jpeg()),
            // EOI — must be at exact EOF (zero trailing polyglot bytes)
            0xD9 => {
                if !seen_sof || !seen_sos {
                    return Err(invalid_jpeg());
                }
                if pos != raw.len() {
                    return Err(DomainError::ValidationError(
                        "JPEG avatar contains unexpected trailing data after EOI.".to_owned(),
                    ));
                }
                out.extend_from_slice(&[0xFF, 0xD9]);
                break;
            }
            // TEM (standalone marker with no payload) — strip
            0x01 => {}
            // Variable-length segments
            _ => {
                let len_end = pos.checked_add(2).ok_or_else(invalid_jpeg)?;
                if len_end > raw.len() {
                    return Err(invalid_jpeg());
                }
                let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
                if seg_len < 2 {
                    return Err(invalid_jpeg());
                }
                let seg_end = pos.checked_add(seg_len).ok_or_else(invalid_jpeg)?;
                if seg_end > raw.len() {
                    return Err(invalid_jpeg());
                }
                let payload = &raw[len_end..seg_end];

                match marker {
                    // Baseline / Extended / Progressive SOF
                    0xC0..=0xC2 => {
                        if seen_sof || payload.len() < 6 {
                            return Err(invalid_jpeg());
                        }
                        let precision = payload[0];
                        let h = u32::from(u16::from_be_bytes([payload[1], payload[2]]));
                        let w = u32::from(u16::from_be_bytes([payload[3], payload[4]]));
                        let components = payload[5] as usize;
                        if precision != 8
                            || !matches!(components, 1 | 3 | 4)
                            || payload.len() != 6 + 3 * components
                        {
                            return Err(invalid_jpeg());
                        }
                        validate_dimensions(w, h)?;
                        width = w;
                        height = h;
                        sof_components = components;
                        seen_sof = true;
                        out.push(0xFF);
                        out.push(marker);
                        out.extend_from_slice(&raw[pos..seg_end]);
                    }
                    // Reject arithmetic / lossless / hierarchical SOF variants
                    0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF => {
                        return Err(DomainError::ValidationError(
                            "Unsupported JPEG encoding variant.".to_owned(),
                        ));
                    }
                    // DQT / DHT (must carry non-empty table payload)
                    0xDB | 0xC4 => {
                        if payload.is_empty() {
                            return Err(invalid_jpeg());
                        }
                        out.push(0xFF);
                        out.push(marker);
                        out.extend_from_slice(&raw[pos..seg_end]);
                    }
                    // DRI (must have 2-byte payload)
                    0xDD => {
                        if payload.len() != 2 {
                            return Err(invalid_jpeg());
                        }
                        out.push(0xFF);
                        out.push(marker);
                        out.extend_from_slice(&raw[pos..seg_end]);
                    }
                    // APP0 JFIF — replace valid >=14-byte JFIF header with canonical thumbnail-free JFIF header
                    0xE0 => {
                        if !emitted_jfif && payload.len() >= 14 && payload.starts_with(b"JFIF\0") {
                            out.extend_from_slice(&CANONICAL_JFIF_APP0);
                            emitted_jfif = true;
                        }
                    }
                    // APP14 Adobe color transform tag (exact 12-byte structure only)
                    0xEE => {
                        if payload.len() == 12 && payload.starts_with(b"Adobe") {
                            out.push(0xFF);
                            out.push(marker);
                            out.extend_from_slice(&raw[pos..seg_end]);
                        }
                    }
                    // APP1 (EXIF/GPS/XMP/thumbnails), APP2..APP13 (ICC/IPTC/Photoshop), APP15, COM -> STRIP
                    0xE1..=0xED | 0xEF | 0xFE => {}
                    // SOS — validate ITU-T T.81 header & scan non-empty entropy data
                    0xDA => {
                        if !seen_sof || payload.len() < 6 {
                            return Err(invalid_jpeg());
                        }
                        let ns = usize::from(payload[0]);
                        if !(1..=sof_components).contains(&ns) || payload.len() != 4 + 2 * ns {
                            return Err(invalid_jpeg());
                        }
                        seen_sos = true;
                        out.push(0xFF);
                        out.push(marker);
                        out.extend_from_slice(&raw[pos..seg_end]);
                        pos = seg_end;

                        let scan_start = pos;
                        let next_marker_pos = scan_jpeg_entropy_data(raw, pos)?;
                        if next_marker_pos <= scan_start {
                            return Err(invalid_jpeg());
                        }
                        out.extend_from_slice(&raw[scan_start..next_marker_pos]);
                        pos = next_marker_pos;
                        continue;
                    }
                    // Any other unknown segment: strip safely
                    _ => {}
                }

                pos = seg_end;
            }
        }
    }

    Ok(SanitizedAvatar {
        format: AvatarFormat::Jpeg,
        width,
        height,
        bytes: out,
    })
}

fn scan_jpeg_entropy_data(raw: &[u8], start: usize) -> Result<usize, DomainError> {
    let mut i = start;
    while i < raw.len() {
        if raw[i] != 0xFF {
            i += 1;
            continue;
        }
        let marker_start = i;
        while i < raw.len() && raw[i] == 0xFF {
            i += 1;
        }
        if i >= raw.len() {
            return Err(invalid_jpeg());
        }
        let next = raw[i];
        // ITU-T T.81: byte stuffing (0xFF 0x00) is only legal after a SINGLE 0xFF
        if next == 0x00 {
            if i - marker_start > 1 {
                return Err(invalid_jpeg());
            }
            i += 1;
            continue;
        }
        // Restart markers (0xFF D0..=D7, optionally preceded by 0xFF fill bytes) stay inside entropy scan
        if (0xD0..=0xD7).contains(&next) {
            i += 1;
            continue;
        }
        return Ok(marker_start);
    }
    Err(invalid_jpeg())
}

fn invalid_jpeg() -> DomainError {
    DomainError::ValidationError("Invalid or corrupted JPEG avatar image.".to_owned())
}

// ============================================================================
// WebP Structural Validator & EXIF/XMP/ICCP Stripper
// ============================================================================

fn parse_vp8_dimensions(payload: &[u8]) -> Result<(u32, u32), DomainError> {
    if payload.len() < 10 {
        return Err(invalid_webp());
    }
    // Bit 0 == 0 indicates keyframe
    if (payload[0] & 1) != 0 {
        return Err(invalid_webp());
    }
    // VP8 keyframe start code
    if payload[3] != 0x9D || payload[4] != 0x01 || payload[5] != 0x2A {
        return Err(invalid_webp());
    }
    let width = u32::from(u16::from_le_bytes([payload[6], payload[7]]) & 0x3FFF);
    let height = u32::from(u16::from_le_bytes([payload[8], payload[9]]) & 0x3FFF);
    validate_dimensions(width, height)?;
    Ok((width, height))
}

fn parse_vp8l_dimensions(payload: &[u8]) -> Result<(u32, u32), DomainError> {
    if payload.len() < 5 || payload[0] != 0x2F {
        return Err(invalid_webp());
    }
    let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
    let version = (bits >> 29) & 0x07;
    if version != 0 {
        return Err(invalid_webp());
    }
    let width = (bits & 0x3FFF) + 1;
    let height = ((bits >> 14) & 0x3FFF) + 1;
    validate_dimensions(width, height)?;
    Ok((width, height))
}

fn append_riff_chunk(out: &mut Vec<u8>, fourcc: &[u8; 4], payload: &[u8]) {
    out.extend_from_slice(fourcc);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    if (payload.len() & 1) == 1 {
        out.push(0x00);
    }
}

fn sanitize_webp(raw: &[u8]) -> Result<SanitizedAvatar, DomainError> {
    if raw.len() < 20 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return Err(invalid_webp());
    }
    let riff_size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if 8usize.checked_add(riff_size) != Some(raw.len()) {
        return Err(DomainError::ValidationError(
            "WebP avatar length does not match RIFF header or contains trailing data.".to_owned(),
        ));
    }

    // Parse all RIFF sub-chunks
    let mut pos: usize = 12;
    let mut chunks: Vec<([u8; 4], &[u8])> = Vec::new();
    while pos < raw.len() {
        if chunks.len() >= MAX_WEBP_CHUNKS {
            return Err(DomainError::ValidationError(
                "WebP avatar contains too many chunks.".to_owned(),
            ));
        }
        let header_end = pos.checked_add(8).ok_or_else(invalid_webp)?;
        if header_end > raw.len() {
            return Err(invalid_webp());
        }
        let fourcc = [raw[pos], raw[pos + 1], raw[pos + 2], raw[pos + 3]];
        let chunk_size = u32::from_le_bytes([raw[pos + 4], raw[pos + 5], raw[pos + 6], raw[pos + 7]]) as usize;
        let payload_end = header_end.checked_add(chunk_size).ok_or_else(invalid_webp)?;
        let padded_end = payload_end
            .checked_add(chunk_size & 1)
            .ok_or_else(invalid_webp)?;
        if padded_end > raw.len() {
            return Err(invalid_webp());
        }
        chunks.push((fourcc, &raw[header_end..payload_end]));
        pos = padded_end;
    }

    if chunks.is_empty() {
        return Err(invalid_webp());
    }

    match &chunks[0].0 {
        b"VP8 " => {
            if chunks.len() != 1 {
                return Err(invalid_webp());
            }
            let payload = chunks[0].1;
            let (width, height) = parse_vp8_dimensions(payload)?;
            let mut body = Vec::with_capacity(raw.len());
            body.extend_from_slice(b"WEBP");
            append_riff_chunk(&mut body, b"VP8 ", payload);
            let out = wrap_riff(body);
            Ok(SanitizedAvatar {
                format: AvatarFormat::Webp,
                width,
                height,
                bytes: out,
            })
        }
        b"VP8L" => {
            if chunks.len() != 1 {
                return Err(invalid_webp());
            }
            let payload = chunks[0].1;
            let (width, height) = parse_vp8l_dimensions(payload)?;
            let mut body = Vec::with_capacity(raw.len());
            body.extend_from_slice(b"WEBP");
            append_riff_chunk(&mut body, b"VP8L", payload);
            let out = wrap_riff(body);
            Ok(SanitizedAvatar {
                format: AvatarFormat::Webp,
                width,
                height,
                bytes: out,
            })
        }
        b"VP8X" => {
            let vp8x = chunks[0].1;
            if vp8x.len() != 10 {
                return Err(invalid_webp());
            }
            let flags = vp8x[0];
            if (flags & 0xC1) != 0 || vp8x[1] != 0 || vp8x[2] != 0 || vp8x[3] != 0 {
                return Err(invalid_webp());
            }
            // Reject animated WebP
            if (flags & 0x02) != 0 {
                return Err(DomainError::ValidationError(
                    "Animated WebP avatars are not supported.".to_owned(),
                ));
            }
            let canvas_w = (u32::from(vp8x[4])
                | (u32::from(vp8x[5]) << 8)
                | (u32::from(vp8x[6]) << 16))
                + 1;
            let canvas_h = (u32::from(vp8x[7])
                | (u32::from(vp8x[8]) << 8)
                | (u32::from(vp8x[9]) << 16))
                + 1;
            validate_dimensions(canvas_w, canvas_h)?;

            let mut alph_chunk: Option<&[u8]> = None;
            let mut image_chunk: Option<([u8; 4], &[u8])> = None;

            for &(fourcc, payload) in &chunks[1..] {
                match &fourcc {
                    b"ANIM" | b"ANMF" => {
                        return Err(DomainError::ValidationError(
                            "Animated WebP avatars are not supported.".to_owned(),
                        ));
                    }
                    b"ALPH" => {
                        if alph_chunk.is_some()
                            || image_chunk.is_some()
                            || (flags & 0x10) == 0
                            || payload.is_empty()
                            || (payload[0] & 0xC0) != 0
                            || (payload[0] & 0x03) > 1
                        {
                            return Err(invalid_webp());
                        }
                        alph_chunk = Some(payload);
                    }
                    b"VP8 " => {
                        if image_chunk.is_some() {
                            return Err(invalid_webp());
                        }
                        let (w, h) = parse_vp8_dimensions(payload)?;
                        if w != canvas_w || h != canvas_h {
                            return Err(invalid_webp());
                        }
                        image_chunk = Some((fourcc, payload));
                    }
                    b"VP8L" => {
                        if image_chunk.is_some() || alph_chunk.is_some() {
                            return Err(invalid_webp());
                        }
                        let (w, h) = parse_vp8l_dimensions(payload)?;
                        if w != canvas_w || h != canvas_h {
                            return Err(invalid_webp());
                        }
                        image_chunk = Some((fourcc, payload));
                    }
                    // Strip EXIF, XMP , ICCP, and any unknown chunks
                    _ => {}
                }
            }

            let Some((img_fourcc, img_payload)) = image_chunk else {
                return Err(invalid_webp());
            };

            let mut body = Vec::with_capacity(raw.len());
            body.extend_from_slice(b"WEBP");
            if let Some(alph) = alph_chunk {
                // Rebuild minimal VP8X with ONLY the alpha flag (0x10) set — ICCP/EXIF/XMP/ANIM cleared
                let mut clean_vp8x = [0u8; 10];
                clean_vp8x[0] = 0x10;
                clean_vp8x[4..10].copy_from_slice(&vp8x[4..10]);
                append_riff_chunk(&mut body, b"VP8X", &clean_vp8x);
                append_riff_chunk(&mut body, b"ALPH", alph);
                append_riff_chunk(&mut body, &img_fourcc, img_payload);
            } else {
                // Simplify to clean Simple WebP with zero VP8X metadata flags
                append_riff_chunk(&mut body, &img_fourcc, img_payload);
            }

            Ok(SanitizedAvatar {
                format: AvatarFormat::Webp,
                width: canvas_w,
                height: canvas_h,
                bytes: wrap_riff(body),
            })
        }
        _ => Err(invalid_webp()),
    }
}

fn wrap_riff(body: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    out
}

fn invalid_webp() -> DomainError {
    DomainError::ValidationError("Invalid or corrupted WebP avatar image.".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_png_chunk(chunk_type: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(chunk_type);
        out.extend_from_slice(data);
        out.extend_from_slice(&crc32_ieee(chunk_type, data).to_be_bytes());
        out
    }

    fn build_minimal_png(w: u32, h: u32, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        out.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr));
        for (ctype, cdata) in extra_chunks {
            out.extend_from_slice(&make_png_chunk(ctype, cdata));
        }
        // Minimal non-empty IDAT payload
        out.extend_from_slice(&make_png_chunk(b"IDAT", &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01]));
        out.extend_from_slice(&make_png_chunk(b"IEND", &[]));
        out
    }

    fn build_minimal_jpeg(w: u16, h: u16, extra_segments: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8];
        for (marker, payload) in extra_segments {
            out.push(0xFF);
            out.push(*marker);
            out.extend_from_slice(&((payload.len() + 2) as u16).to_be_bytes());
            out.extend_from_slice(payload);
        }
        // SOF0 with 3 components
        let mut sof = vec![8u8];
        sof.extend_from_slice(&h.to_be_bytes());
        sof.extend_from_slice(&w.to_be_bytes());
        sof.push(3);
        sof.extend_from_slice(&[1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1]);
        out.push(0xFF);
        out.push(0xC0);
        out.extend_from_slice(&((sof.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&sof);
        // SOS + entropy scan + EOI
        let sos = [3u8, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0];
        out.push(0xFF);
        out.push(0xDA);
        out.extend_from_slice(&((sos.len() + 2) as u16).to_be_bytes());
        out.extend_from_slice(&sos);
        out.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34]); // byte-stuffed entropy data
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    fn build_vp8l_payload(w: u32, h: u32) -> Vec<u8> {
        let bits: u32 = (w - 1) | ((h - 1) << 14);
        let mut p = vec![0x2F];
        p.extend_from_slice(&bits.to_le_bytes());
        p.extend_from_slice(&[0x00, 0x00, 0x00]);
        p
    }

    fn build_vp8x_webp(w: u32, h: u32, flags: u8, extra_chunks: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        let mut vp8x = [0u8; 10];
        vp8x[0] = flags;
        let wm1 = w - 1;
        let hm1 = h - 1;
        vp8x[4] = (wm1 & 0xFF) as u8;
        vp8x[5] = ((wm1 >> 8) & 0xFF) as u8;
        vp8x[6] = ((wm1 >> 16) & 0xFF) as u8;
        vp8x[7] = (hm1 & 0xFF) as u8;
        vp8x[8] = ((hm1 >> 8) & 0xFF) as u8;
        vp8x[9] = ((hm1 >> 16) & 0xFF) as u8;
        append_riff_chunk(&mut body, b"VP8X", &vp8x);
        for (cc, payload) in extra_chunks {
            append_riff_chunk(&mut body, cc, payload);
        }
        wrap_riff(body)
    }

    #[test]
    fn png_strips_exif_text_and_rejects_apng_crc_and_polyglot() {
        let png = build_minimal_png(
            256,
            256,
            &[
                (b"eXIf", b"GPS_HOME_41.3851_2.1734"),
                (b"tEXt", b"Comment\0SecretCameraSerial123"),
                (b"iTXt", b"XML:com.adobe.xmp\0\0\0\0\0<xmp/>"),
                (b"sRGB", &[0]),
            ],
        );
        let clean = validate_and_strip_avatar(&png).expect("valid png");
        assert_eq!(clean.format, AvatarFormat::Png);
        assert_eq!((clean.width, clean.height), (256, 256));
        assert!(!clean.bytes.windows(4).any(|w| w == b"eXIf" || w == b"tEXt" || w == b"iTXt"));
        assert!(!clean.bytes.windows(8).any(|w| w == b"GPS_HOME"));
        assert!(clean.bytes.windows(4).any(|w| w == b"sRGB"));

        // Trailing polyglot bytes after IEND must fail
        let mut polyglot = png.clone();
        polyglot.extend_from_slice(b"<script>alert(1)</script>");
        assert!(validate_and_strip_avatar(&polyglot).is_err());

        // Corrupted CRC must fail
        let mut bad_crc = png.clone();
        let last = bad_crc.len() - 1;
        bad_crc[last] ^= 0xFF;
        assert!(validate_and_strip_avatar(&bad_crc).is_err());

        // APNG animation chunk must fail
        let apng = build_minimal_png(64, 64, &[(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0])]);
        assert!(validate_and_strip_avatar(&apng).is_err());

        // Decompression bomb > 2048x2048 must fail
        let bomb = build_minimal_png(4096, 4096, &[]);
        assert!(validate_and_strip_avatar(&bomb).is_err());
    }

    #[test]
    fn jpeg_strips_exif_gps_xmp_com_and_rejects_trailing_polyglot() {
        let jpg = build_minimal_jpeg(
            256,
            256,
            &[
                (0xE0, b"JFIF\0\x01\x01\x00\x00\x01\x00\x01\x00\x00"),
                (0xE1, b"Exif\0\0GPS_CHILD_SCHOOL_COORDS"),
                (0xFE, b"SecretComment"),
            ],
        );
        let clean = validate_and_strip_avatar(&jpg).expect("valid jpeg");
        assert_eq!(clean.format, AvatarFormat::Jpeg);
        assert_eq!((clean.width, clean.height), (256, 256));
        assert!(!clean.bytes.windows(4).any(|w| w == b"Exif"));
        assert!(!clean.bytes.windows(9).any(|w| w == b"GPS_CHILD"));
        assert!(!clean.bytes.windows(13).any(|w| w == b"SecretComment"));
        assert!(clean.bytes.windows(5).any(|w| w == b"JFIF\0"));

        let mut polyglot = jpg.clone();
        polyglot.extend_from_slice(b"<html>bad</html>");
        assert!(validate_and_strip_avatar(&polyglot).is_err());
    }

    #[test]
    fn webp_strips_exif_xmp_and_rejects_animated_and_trailing_bytes() {
        let vp8l = build_vp8l_payload(256, 256);
        let webp = build_vp8x_webp(
            256,
            256,
            0x0C, // EXIF + XMP flags
            &[
                (b"VP8L", &vp8l),
                (b"EXIF", b"GPS_LAT_LON_PRIVATE"),
                (b"XMP ", b"<x:xmpmeta/>"),
            ],
        );
        let clean = validate_and_strip_avatar(&webp).expect("valid extended webp");
        assert_eq!(clean.format, AvatarFormat::Webp);
        assert_eq!((clean.width, clean.height), (256, 256));
        assert!(!clean.bytes.windows(4).any(|w| w == b"EXIF" || w == b"XMP "));
        assert!(!clean.bytes.windows(7).any(|w| w == b"GPS_LAT"));

        // Animated WebP must be rejected
        let anim = build_vp8x_webp(64, 64, 0x02, &[(b"ANIM", &[0; 6]), (b"VP8L", &build_vp8l_payload(64, 64))]);
        assert!(validate_and_strip_avatar(&anim).is_err());

        // Trailing bytes must be rejected
        let mut trailing = clean.bytes.clone();
        trailing.extend_from_slice(b"extra");
        assert!(validate_and_strip_avatar(&trailing).is_err());
    }

    #[test]
    fn rejects_svg_gif_html_empty_and_oversized() {
        assert!(validate_and_strip_avatar(b"").is_err());
        assert!(validate_and_strip_avatar(b"<svg xmlns='http://www.w3.org/2000/svg'/>").is_err());
        assert!(validate_and_strip_avatar(b"GIF89a\x01\x00\x01\x00").is_err());
        assert!(validate_and_strip_avatar(b"<!DOCTYPE html><html></html>").is_err());
        let big = vec![0x89u8; MAX_AVATAR_BYTES + 1];
        assert!(validate_and_strip_avatar(&big).is_err());
    }

    fn build_png_with_color_type(
        w: u32,
        h: u32,
        bit_depth: u8,
        color_type: u8,
        extra_chunks: &[(&[u8; 4], &[u8])],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut ihdr = [0u8; 13];
        ihdr[0..4].copy_from_slice(&w.to_be_bytes());
        ihdr[4..8].copy_from_slice(&h.to_be_bytes());
        ihdr[8] = bit_depth;
        ihdr[9] = color_type;
        out.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr));
        for (ctype, cdata) in extra_chunks {
            out.extend_from_slice(&make_png_chunk(ctype, cdata));
        }
        out.extend_from_slice(&make_png_chunk(
            b"IDAT",
            &[0x78, 0x9C, 0x63, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01],
        ));
        out.extend_from_slice(&make_png_chunk(b"IEND", &[]));
        out
    }

    #[test]
    fn png_enforces_strict_ancillary_chunk_rules() {
        // Valid indexed PNG with PLTE (2 entries) + tRNS (2 alpha bytes) + bKGD (1 byte)
        let valid_indexed = build_png_with_color_type(
            32,
            32,
            8,
            3,
            &[
                (b"PLTE", &[255, 0, 0, 0, 255, 0]),
                (b"tRNS", &[255, 128]),
                (b"bKGD", &[0]),
                (b"sRGB", &[0]),
            ],
        );
        let clean = validate_and_strip_avatar(&valid_indexed).expect("valid indexed png");
        assert!(clean.bytes.windows(4).any(|w| w == b"tRNS"));
        assert!(clean.bytes.windows(4).any(|w| w == b"PLTE"));

        // Invalid: tRNS on RGBA (color_type 6) must be rejected
        let trns_on_rgba = build_png_with_color_type(32, 32, 8, 6, &[(b"tRNS", &[0, 0, 0, 0, 0, 0])]);
        assert!(validate_and_strip_avatar(&trns_on_rgba).is_err());

        // Invalid: oversized sRGB (len 2 instead of 1) must be rejected
        let bad_srgb = build_png_with_color_type(32, 32, 8, 6, &[(b"sRGB", &[0, 0])]);
        assert!(validate_and_strip_avatar(&bad_srgb).is_err());

        // Invalid: duplicate sRGB must be rejected
        let dup_srgb = build_png_with_color_type(32, 32, 8, 6, &[(b"sRGB", &[0]), (b"sRGB", &[1])]);
        assert!(validate_and_strip_avatar(&dup_srgb).is_err());

        // Invalid: PLTE on grayscale (color_type 0) must be rejected
        let plte_on_gray = build_png_with_color_type(32, 32, 8, 0, &[(b"PLTE", &[0, 0, 0])]);
        assert!(validate_and_strip_avatar(&plte_on_gray).is_err());

        // Invalid: tRNS exceeding PLTE entry count must be rejected
        let oversized_trns = build_png_with_color_type(
            32,
            32,
            8,
            3,
            &[(b"PLTE", &[255, 0, 0]), (b"tRNS", &[255, 128])],
        );
        assert!(validate_and_strip_avatar(&oversized_trns).is_err());
    }

    #[test]
    fn jpeg_handles_progressive_rst_and_rejects_malformed_stuffing_sos_and_size_expansion() {
        // Progressive JPEG (SOF2) with DQT, DHT, and RST0..RST7 markers inside entropy scan
        let mut prog = vec![0xFF, 0xD8];
        // DQT (1 byte dummy table)
        prog.extend_from_slice(&[0xFF, 0xDB, 0x00, 0x03, 0x00]);
        // DHT (1 byte dummy table)
        prog.extend_from_slice(&[0xFF, 0xC4, 0x00, 0x03, 0x00]);
        // SOF2 (0xC2): 64x64, 3 components
        let sof2 = [
            8u8, 0, 64, 0, 64, 3, 1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1,
        ];
        prog.extend_from_slice(&[0xFF, 0xC2]);
        prog.extend_from_slice(&((sof2.len() + 2) as u16).to_be_bytes());
        prog.extend_from_slice(&sof2);
        // Scan 1 (component 1) with RST0 marker
        let sos1 = [1u8, 1, 0, 0, 0, 0];
        prog.extend_from_slice(&[0xFF, 0xDA]);
        prog.extend_from_slice(&((sos1.len() + 2) as u16).to_be_bytes());
        prog.extend_from_slice(&sos1);
        prog.extend_from_slice(&[0x12, 0xFF, 0xD0, 0x34, 0xFF, 0xD7, 0x56]);
        // Scan 2 (component 2)
        let sos2 = [1u8, 2, 0x11, 0, 63, 0];
        prog.extend_from_slice(&[0xFF, 0xDA]);
        prog.extend_from_slice(&((sos2.len() + 2) as u16).to_be_bytes());
        prog.extend_from_slice(&sos2);
        prog.extend_from_slice(&[0xAB, 0xFF, 0x00, 0xCD]);
        prog.extend_from_slice(&[0xFF, 0xD9]);

        let clean = validate_and_strip_avatar(&prog).expect("valid progressive jpeg with RST");
        assert_eq!((clean.width, clean.height), (64, 64));

        // Illegal 0xFF 0xFF 0x00 stuffing inside entropy scan must be rejected
        let mut bad_stuff = build_minimal_jpeg(64, 64, &[]);
        let eoi_idx = bad_stuff.len() - 2;
        bad_stuff.splice(eoi_idx..eoi_idx, [0xFF, 0xFF, 0x00]);
        assert!(validate_and_strip_avatar(&bad_stuff).is_err());

        // Malformed SOS (Ns = 4 exceeds sof_components = 3) must be rejected
        let mut bad_sos = vec![0xFF, 0xD8];
        bad_sos.extend_from_slice(&[0xFF, 0xC0]);
        bad_sos.extend_from_slice(&((sof2.len() + 2) as u16).to_be_bytes());
        bad_sos.extend_from_slice(&sof2);
        let invalid_sos = [4u8, 1, 0, 2, 0, 3, 0, 4, 0, 0, 63, 0];
        bad_sos.extend_from_slice(&[0xFF, 0xDA]);
        bad_sos.extend_from_slice(&((invalid_sos.len() + 2) as u16).to_be_bytes());
        bad_sos.extend_from_slice(&invalid_sos);
        bad_sos.extend_from_slice(&[0x12, 0xFF, 0xD9]);
        assert!(validate_and_strip_avatar(&bad_sos).is_err());

        // Exact 512 KiB JPEG with short APP0 (<14 bytes) must strip APP0 rather than expanding past MAX_AVATAR_BYTES
        let base_short = build_minimal_jpeg(64, 64, &[(0xE0, b"JFIF\0")]);
        let pad_needed = MAX_AVATAR_BYTES - base_short.len();
        let mut exact_max = base_short[..base_short.len() - 2].to_vec();
        exact_max.resize(exact_max.len() + pad_needed, 0x42);
        exact_max.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(exact_max.len(), MAX_AVATAR_BYTES);
        let sanitized_exact = validate_and_strip_avatar(&exact_max).expect("exact 512KiB jpeg");
        assert!(sanitized_exact.bytes.len() <= MAX_AVATAR_BYTES);
        assert!(
            !sanitized_exact.bytes.windows(5).any(|w| w == b"JFIF\0"),
            "Short APP0 must be stripped rather than expanded to canonical 14-byte JFIF"
        );
    }

    #[test]
    fn webp_supports_vp8_vp8l_vp8x_alph_and_rejects_invalid_alph_and_bad_padding() {
        // Simple VP8 lossy WebP (with odd payload length -> padded to even)
        let vp8_payload = [
            0x00, 0x00, 0x00, // keyframe bit 0 == 0
            0x9D, 0x01, 0x2A, // VP8 start code
            64, 0, // width = 64
            32, 0, // height = 32
            0xAA, // odd 11th byte -> triggers 1-byte RIFF padding
        ];
        let mut body = b"WEBP".to_vec();
        append_riff_chunk(&mut body, b"VP8 ", &vp8_payload);
        let simple_vp8 = wrap_riff(body);
        let clean_vp8 = validate_and_strip_avatar(&simple_vp8).expect("valid simple VP8 webp");
        assert_eq!((clean_vp8.width, clean_vp8.height), (64, 32));
        assert_eq!(clean_vp8.bytes.len() % 2, 0);

        // Simple VP8L lossless WebP
        let mut body_l = b"WEBP".to_vec();
        append_riff_chunk(&mut body_l, b"VP8L", &build_vp8l_payload(48, 48));
        let simple_vp8l = wrap_riff(body_l);
        let clean_vp8l = validate_and_strip_avatar(&simple_vp8l).expect("valid simple VP8L webp");
        assert_eq!((clean_vp8l.width, clean_vp8l.height), (48, 48));

        // Extended VP8X + valid ALPH + VP8 (with EXIF stripped, keeping only alpha flag 0x10)
        let valid_alph = [0x00u8, 0xFF, 0x80]; // reserved=0, preprocessing=0, filter=0, compression=0
        let vp8x_alpha = build_vp8x_webp(
            64,
            32,
            0x18, // alpha (0x10) + exif (0x08)
            &[
                (b"ALPH", &valid_alph),
                (b"VP8 ", &vp8_payload),
                (b"EXIF", b"SECRET_EXIF"),
            ],
        );
        let clean_alpha = validate_and_strip_avatar(&vp8x_alpha).expect("valid VP8X+ALPH+VP8");
        assert_eq!((clean_alpha.width, clean_alpha.height), (64, 32));
        assert!(clean_alpha.bytes.windows(4).any(|w| w == b"ALPH"));
        assert!(!clean_alpha.bytes.windows(4).any(|w| w == b"EXIF"));

        // Invalid ALPH: VP8X alpha flag NOT set (0x00)
        let alph_no_flag = build_vp8x_webp(64, 32, 0x00, &[(b"ALPH", &valid_alph), (b"VP8 ", &vp8_payload)]);
        assert!(validate_and_strip_avatar(&alph_no_flag).is_err());

        // Invalid ALPH: reserved upper bits non-zero (0xC0) or invalid compression (0x02)
        let bad_alph_reserved = build_vp8x_webp(64, 32, 0x10, &[(b"ALPH", &[0x80, 0x00]), (b"VP8 ", &vp8_payload)]);
        assert!(validate_and_strip_avatar(&bad_alph_reserved).is_err());
        let bad_alph_comp = build_vp8x_webp(64, 32, 0x10, &[(b"ALPH", &[0x02, 0x00]), (b"VP8 ", &vp8_payload)]);
        assert!(validate_and_strip_avatar(&bad_alph_comp).is_err());

        // Invalid: ALPH combined with VP8L
        let alph_with_vp8l = build_vp8x_webp(
            64,
            32,
            0x10,
            &[(b"ALPH", &valid_alph), (b"VP8L", &build_vp8l_payload(64, 32))],
        );
        assert!(validate_and_strip_avatar(&alph_with_vp8l).is_err());
    }
}
