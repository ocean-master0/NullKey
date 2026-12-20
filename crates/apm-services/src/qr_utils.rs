//! Offline Wi-Fi & structured QR PNG encoding helpers (`Spec 30`).

use base64::{Engine as _, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

use crate::error::{Result, ServiceError};
use crate::twofa::render_qr_png;

/// Escape `\`, `;`, `,`, `:`, `"` according to the ZXing `WIFI:` QR payload convention.
pub fn escape_wifi_qr_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() + 4);
    for ch in input.chars() {
        if matches!(ch, '\\' | ';' | ',' | ':' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// Build standard `WIFI:T:<auth>;S:<ssid>;P:<password>;H:<hidden>;;` URI inside `Zeroizing<String>`.
pub fn build_wifi_qr_payload(
    ssid: &str,
    security: &str,
    password: &str,
    hidden: bool,
) -> Result<Zeroizing<String>> {
    let trimmed_ssid = ssid.trim();
    if trimmed_ssid.is_empty() {
        return Err(ServiceError::Export("Wi-Fi SSID cannot be empty".into()));
    }
    let auth = match security.trim() {
        "WPA" | "WPA2" | "WPA3" => "WPA",
        "WEP" => "WEP",
        "nopass" => "nopass",
        other => {
            return Err(ServiceError::Export(format!(
                "unsupported Wi-Fi QR security type '{other}'"
            )));
        }
    };
    let esc_ssid = escape_wifi_qr_component(trimmed_ssid);
    let esc_pass = escape_wifi_qr_component(password);
    let payload = if auth == "nopass" {
        format!("WIFI:T:nopass;S:{esc_ssid};H:{hidden};;")
    } else {
        format!("WIFI:T:{auth};S:{esc_ssid};P:{esc_pass};H:{hidden};;")
    };
    Ok(Zeroizing::new(payload))
}

/// Render an offline scannable `data:image/png;base64,...` URI for a Wi-Fi credential.
pub fn render_wifi_qr_data_uri(
    ssid: &str,
    security: &str,
    password: &str,
    hidden: bool,
) -> Result<Zeroizing<String>> {
    let payload = build_wifi_qr_payload(ssid, security, password, hidden)?;
    let png = Zeroizing::new(render_qr_png(&payload)?);
    let b64 = Zeroizing::new(STANDARD.encode(&*png));
    Ok(Zeroizing::new(format!("data:image/png;base64,{}", *b64)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wifi_qr_escapes_special_chars_and_renders_valid_png() {
        let uri = build_wifi_qr_payload(
            r#"My;Home\WiFi"#,
            "WPA3",
            r#"pass:word"1,2"#,
            true,
        )
        .unwrap();
        assert_eq!(
            uri.as_str(),
            r#"WIFI:T:WPA;S:My\;Home\\WiFi;P:pass\:word\"1\,2;H:true;;"#
        );

        let data_uri = render_wifi_qr_data_uri("Studio_5G", "WPA2", "Secret#2026", false).unwrap();
        assert!(data_uri.starts_with("data:image/png;base64,"));
        let raw_b64 = data_uri.trim_start_matches("data:image/png;base64,");
        let bytes = STANDARD.decode(raw_b64).unwrap();
        assert!(bytes.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]));
    }
}
