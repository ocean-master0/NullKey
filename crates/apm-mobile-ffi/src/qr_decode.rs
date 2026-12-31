//! Dual pure-Rust QR decoding (`rxing 0.9.4` + `rqrr 0.10.1`) over CameraX `YUV_420_888` Y-luma planes.
//!
//! Zero C++ / `libc++_shared.so` dependency, guaranteed 16 KB page alignment, and
//! F-Droid reproducible. Handles row stride padding, sensor rotation (`0/90/180/270`),
//! strict pixel-count DoS caps (fits `1920x1080`), dense LCD-screen QR moiré/glare
//! (`rxing` `HybridBinarizer` + `TryHarder`), and inverted retry (`255 - y`) for dark OLED QRs.

use rqrr::PreparedImage;
use rxing::common::HybridBinarizer;
use rxing::qrcode::QRCodeReader;
use rxing::{BinaryBitmap, DecodeHints, Luma8Source, Reader};

use crate::types::{DecodedQrResult, MobileError};

pub const MAX_QR_LUMA_PIXELS: usize = 2_500_000;

#[allow(clippy::too_many_arguments)]
fn map_rotated_luma(
    y_plane: &[u8],
    src_w: usize,
    src_h: usize,
    row_stride: usize,
    rotation_degrees: u32,
    dst_x: usize,
    dst_y: usize,
    invert: bool,
) -> u8 {
    let (sx, sy) = match rotation_degrees {
        0 => (dst_x, dst_y),
        // 90 deg clockwise: dst(w=src_h, h=src_w), pixel (x,y) comes from (y, src_h - 1 - x)
        90 => (dst_y, src_h - 1 - dst_x),
        180 => (src_w - 1 - dst_x, src_h - 1 - dst_y),
        // 270 deg clockwise: dst(w=src_h, h=src_w), pixel (x,y) comes from (src_w - 1 - y, x)
        270 => (src_w - 1 - dst_y, dst_x),
        _ => (dst_x, dst_y),
    };
    let val = y_plane[sy * row_stride + sx];
    if invert { 255 - val } else { val }
}

fn build_rotated_buffer(
    y_plane: &[u8],
    src_w: usize,
    src_h: usize,
    row_stride: usize,
    rotation_degrees: u32,
) -> (usize, usize, Vec<u8>) {
    let (dst_w, dst_h) = match rotation_degrees {
        90 | 270 => (src_h, src_w),
        _ => (src_w, src_h),
    };
    let mut out = vec![0u8; dst_w * dst_h];
    for dy in 0..dst_h {
        let row_off = dy * dst_w;
        for dx in 0..dst_w {
            out[row_off + dx] = map_rotated_luma(
                y_plane,
                src_w,
                src_h,
                row_stride,
                rotation_degrees,
                dx,
                dy,
                false,
            );
        }
    }
    (dst_w, dst_h, out)
}

fn try_decode_rxing(luma: &[u8], width: usize, height: usize, invert: bool) -> Option<String> {
    let owned_inv: Option<Vec<u8>> = if invert {
        Some(luma.iter().map(|b| 255 - *b).collect())
    } else {
        None
    };
    let slice = owned_inv.as_deref().unwrap_or(luma);
    let source = Luma8Source::new_with_slice(slice, width as u32, height as u32).ok()?;
    let mut bitmap = BinaryBitmap::new(HybridBinarizer::new(source));
    let hints = DecodeHints {
        TryHarder: Some(true),
        AlsoInverted: Some(false),
        ..Default::default()
    };
    let mut reader = QRCodeReader::new();
    let res = reader.decode_with_hints(&mut bitmap, &hints).ok()?;
    let text = res.getText();
    if text.is_empty() {
        None
    } else {
        Some(text.to_string())
    }
}

fn try_decode_rqrr(luma: &[u8], width: usize, height: usize, invert: bool) -> Option<String> {
    let mut img = PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        let v = luma[y * width + x];
        if invert { 255 - v } else { v }
    });
    for grid in img.detect_grids() {
        if let Ok((_meta, content)) = grid.decode()
            && !content.is_empty()
        {
            return Some(content);
        }
    }
    None
}

/// Validate bounds strictly and decode the first QR grid using dual pure-Rust engines
/// (`rxing` primary for dense LCD QRs + glare/skew, `rqrr` fallback, normal + inverted).
pub fn decode_qr_luma_plane(
    width: u32,
    height: u32,
    row_stride: u32,
    rotation_degrees: u32,
    y_plane: &[u8],
) -> Result<DecodedQrResult, MobileError> {
    if width == 0 || height == 0 {
        return Err(MobileError::InvalidInput {
            msg: "QR frame width and height must be > 0".into(),
        });
    }
    let w = width as usize;
    let h = height as usize;
    let stride = row_stride as usize;
    if stride < w {
        return Err(MobileError::InvalidInput {
            msg: format!("row_stride ({stride}) must be >= width ({w})"),
        });
    }
    let pixels = w.checked_mul(h).ok_or_else(|| MobileError::InvalidInput {
        msg: "QR frame dimensions overflow".into(),
    })?;
    if pixels > MAX_QR_LUMA_PIXELS {
        return Err(MobileError::InvalidInput {
            msg: format!("QR frame ({pixels} px) exceeds {MAX_QR_LUMA_PIXELS} px limit"),
        });
    }
    if !matches!(rotation_degrees, 0 | 90 | 180 | 270) {
        return Err(MobileError::InvalidInput {
            msg: format!("unsupported rotation_degrees {rotation_degrees} (expected 0/90/180/270)"),
        });
    }
    let min_len = (h - 1)
        .checked_mul(stride)
        .and_then(|n| n.checked_add(w))
        .ok_or_else(|| MobileError::InvalidInput {
            msg: "QR buffer stride calculation overflow".into(),
        })?;
    if y_plane.len() < min_len {
        return Err(MobileError::InvalidInput {
            msg: format!(
                "y_plane too short ({} bytes < required {min_len} bytes)",
                y_plane.len()
            ),
        });
    }

    let (dst_w, dst_h, rotated) = build_rotated_buffer(y_plane, w, h, stride, rotation_degrees);

    // Pass 1: rxing HybridBinarizer (best accuracy on dense v10-v14 Desktop LCD QRs).
    if let Some(payload_utf8) = try_decode_rxing(&rotated, dst_w, dst_h, false) {
        return Ok(DecodedQrResult {
            payload_utf8,
            inverted: false,
        });
    }
    // Pass 2: rqrr normal fallback (fast on crisp / small authenticator QRs).
    if let Some(payload_utf8) = try_decode_rqrr(&rotated, dst_w, dst_h, false) {
        return Ok(DecodedQrResult {
            payload_utf8,
            inverted: false,
        });
    }
    // Pass 3: inverted rxing + rqrr for dark-mode OLED screens.
    if let Some(payload_utf8) = try_decode_rxing(&rotated, dst_w, dst_h, true) {
        return Ok(DecodedQrResult {
            payload_utf8,
            inverted: true,
        });
    }
    if let Some(payload_utf8) = try_decode_rqrr(&rotated, dst_w, dst_h, true) {
        return Ok(DecodedQrResult {
            payload_utf8,
            inverted: true,
        });
    }

    Err(MobileError::NotFound {
        msg: "no QR code detected in frame".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_dimensions_stride_rotation_and_short_buffer() {
        assert!(decode_qr_luma_plane(0, 10, 10, 0, &[0; 100]).is_err());
        assert!(decode_qr_luma_plane(10, 0, 10, 0, &[0; 100]).is_err());
        assert!(decode_qr_luma_plane(10, 10, 9, 0, &[0; 100]).is_err());
        assert!(decode_qr_luma_plane(10, 10, 10, 45, &[0; 100]).is_err());
        assert!(decode_qr_luma_plane(2_000, 1_500, 2_000, 0, &[]).is_err());
        // Required length = (10 - 1) * 16 + 10 = 154 bytes.
        assert!(decode_qr_luma_plane(10, 10, 16, 0, &[0; 153]).is_err());
        // Valid blank frame returns NotFound cleanly instead of panicking.
        assert!(matches!(
            decode_qr_luma_plane(10, 10, 16, 90, &[255; 154]),
            Err(MobileError::NotFound { .. })
        ));
    }

    #[test]
    fn rotation_mapping_stays_in_bounds_for_padded_stride() {
        let src_w = 4usize;
        let src_h = 3usize;
        let stride = 8usize;
        let mut buf = vec![0u8; (src_h - 1) * stride + src_w];
        buf[0] = 11; // (0, 0)
        buf[src_w - 1] = 22; // (3, 0)
        buf[(src_h - 1) * stride] = 33; // (0, 2)
        buf[(src_h - 1) * stride + (src_w - 1)] = 44; // (3, 2)

        assert_eq!(
            map_rotated_luma(&buf, src_w, src_h, stride, 0, 0, 0, false),
            11
        );
        assert_eq!(
            map_rotated_luma(&buf, src_w, src_h, stride, 0, 3, 2, true),
            211
        );
        assert_eq!(
            map_rotated_luma(&buf, src_w, src_h, stride, 90, 0, 0, false),
            33
        );
        assert_eq!(
            map_rotated_luma(&buf, src_w, src_h, stride, 180, 0, 0, false),
            44
        );
        assert_eq!(
            map_rotated_luma(&buf, src_w, src_h, stride, 270, 0, 0, false),
            22
        );
    }
}
