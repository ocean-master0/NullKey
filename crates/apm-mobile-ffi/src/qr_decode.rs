//! Pure-Rust QR decoding (`rqrr 0.10.1`) over CameraX `YUV_420_888` Y-luma planes.
//!
//! Zero C++ / `libc++_shared.so` dependency, guaranteed 16 KB page alignment, and
//! F-Droid reproducible. Handles row stride padding, sensor rotation (`0/90/180/270`),
//! strict pixel-count DoS caps, and inverted retry (`255 - y`) for dark-mode OLED QRs.

use rqrr::PreparedImage;

use crate::types::{DecodedQrResult, MobileError};

pub const MAX_QR_LUMA_PIXELS: usize = 2_000_000;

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

fn try_decode_once(
    y_plane: &[u8],
    src_w: usize,
    src_h: usize,
    row_stride: usize,
    rotation_degrees: u32,
    invert: bool,
) -> Option<String> {
    let (dst_w, dst_h) = match rotation_degrees {
        90 | 270 => (src_h, src_w),
        _ => (src_w, src_h),
    };
    let mut img = PreparedImage::prepare_from_greyscale(dst_w, dst_h, |x, y| {
        map_rotated_luma(
            y_plane,
            src_w,
            src_h,
            row_stride,
            rotation_degrees,
            x,
            y,
            invert,
        )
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

/// Validate bounds strictly and decode the first QR grid from a camera Y-luma plane.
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

    if let Some(payload_utf8) = try_decode_once(y_plane, w, h, stride, rotation_degrees, false) {
        return Ok(DecodedQrResult {
            payload_utf8,
            inverted: false,
        });
    }
    if let Some(payload_utf8) = try_decode_once(y_plane, w, h, stride, rotation_degrees, true) {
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
        assert!(decode_qr_luma_plane(2_000, 1_001, 2_000, 0, &[]).is_err());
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
