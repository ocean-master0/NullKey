//! Dedicated Bank & Payment Cards storage (`Spec 30`).
//!
//! Card PAN, CVV, PIN, and notes stay encrypted at rest with per-column & per-row AAD binding
//! under `CTX_VAULT_CARDS`, and summaries expose only `brand`, `last4`, expiry, and cardholder.

use apm_crypto::aead::domains::CTX_VAULT_CARDS;
use apm_crypto::aead::{decrypt_v3_field_b64, encrypt_v3_field_b64};
use apm_crypto::blind_index::compute_blind_index;
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::custom_fields::{ParentKind, delete_custom_fields_on_tx};
use crate::db::Database;
use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CardSummary {
    pub id: String,
    pub title: String,
    pub brand: String,
    pub last4: String,
    pub exp_month: String,
    pub exp_year: String,
    pub cardholder: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct DecryptedCard {
    pub id: String,
    pub title: String,
    pub brand: String,
    pub last4: String,
    pub cardholder: String,
    pub number: Zeroizing<String>,
    pub exp_month: String,
    pub exp_year: String,
    pub cvv: Zeroizing<String>,
    pub pin: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub created_at: String,
    pub updated_at: String,
}

pub struct CardInput<'a> {
    pub id: Option<&'a str>,
    pub title: &'a str,
    pub cardholder: &'a str,
    pub number: &'a str,
    pub exp_month: &'a str,
    pub exp_year: &'a str,
    pub cvv: &'a str,
    pub pin: &'a str,
    pub notes: &'a str,
    pub brand_override: Option<&'a str>,
    pub skip_luhn_check: bool,
    pub overwrite: bool,
}

fn card_aad(col: &str, row_id: &str) -> Vec<u8> {
    format!("vault_cards:{col}:{row_id}:3").into_bytes()
}

/// Strip formatting spaces/hyphens from a card PAN and ensure ASCII digits cleanly.
pub fn normalize_card_digits(raw: &str) -> Result<Zeroizing<String>> {
    let digits: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != '-')
        .collect();
    if digits.len() < 13 || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(VaultError::Validation(
            "card number must contain 13 to 19 numeric digits".into(),
        ));
    }
    Ok(Zeroizing::new(digits))
}

/// Standard Luhn mod-10 checksum verification on normalized ASCII card digits.
pub fn is_luhn_valid(digits: &str) -> bool {
    if digits.len() < 13 || digits.len() > 19 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum.is_multiple_of(10)
}

/// Detect payment card network brand from BIN prefix digits.
pub fn detect_card_brand(digits: &str) -> &'static str {
    if digits.starts_with('4') {
        return "Visa";
    }
    if digits.starts_with("34") || digits.starts_with("37") {
        return "Amex";
    }
    if digits.starts_with("6011") {
        return "Discover";
    }
    if digits.len() >= 3
        && let Ok(p3) = digits[..3].parse::<u32>()
        && (644..=649).contains(&p3)
    {
        return "Discover";
    }
    if digits.starts_with("60")
        || digits.starts_with("65")
        || digits.starts_with("81")
        || digits.starts_with("82")
        || digits.starts_with("508")
    {
        return "RuPay";
    }
    if digits.len() >= 2
        && let Ok(p2) = digits[..2].parse::<u32>()
        && (51..=55).contains(&p2)
    {
        return "Mastercard";
    }
    if digits.len() >= 4
        && let Ok(p4) = digits[..4].parse::<u32>()
        && (2221..=2720).contains(&p4)
    {
        return "Mastercard";
    }
    if digits.starts_with("64") {
        return "Discover";
    }
    "Card"
}

fn validate_expiry_and_codes(
    exp_month: &str,
    exp_year: &str,
    cvv: &str,
    pin: &str,
) -> Result<(String, String)> {
    let m_num: u32 = exp_month
        .trim()
        .parse()
        .map_err(|_| VaultError::Validation("expiry month must be 01..12".into()))?;
    if !(1..=12).contains(&m_num) {
        return Err(VaultError::Validation(
            "expiry month must be between 01 and 12".into(),
        ));
    }

    let y_trim = exp_year.trim();
    let y_raw: u32 = y_trim
        .parse()
        .map_err(|_| VaultError::Validation("expiry year must be numeric (e.g. 2028)".into()))?;
    let y_full = if y_trim.len() == 2 {
        2000 + y_raw
    } else {
        y_raw
    };
    if !(2000..=2100).contains(&y_full) {
        return Err(VaultError::Validation(
            "expiry year must be between 2000 and 2100".into(),
        ));
    }

    let cvv_trim = cvv.trim();
    if !cvv_trim.is_empty()
        && (!(3..=4).contains(&cvv_trim.len()) || !cvv_trim.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(VaultError::Validation(
            "CVV/CVC must be 3 or 4 numeric digits".into(),
        ));
    }

    let pin_trim = pin.trim();
    if !pin_trim.is_empty()
        && (!(4..=12).contains(&pin_trim.len()) || !pin_trim.bytes().all(|b| b.is_ascii_digit()))
    {
        return Err(VaultError::Validation(
            "card PIN must be 4 to 12 numeric digits".into(),
        ));
    }

    Ok((format!("{m_num:02}"), format!("{y_full:04}")))
}

/// Insert or update an encrypted payment card entry, returning its UUID `id`.
pub fn save_card(db: &Database, vault_dek: &[u8; 32], input: CardInput<'_>) -> Result<String> {
    let title = input.title.trim();
    if title.is_empty() {
        return Err(VaultError::Validation("card title cannot be empty".into()));
    }
    let digits = normalize_card_digits(input.number)?;
    if !input.skip_luhn_check && !is_luhn_valid(&digits) {
        return Err(VaultError::Validation(
            "card number failed Luhn check (enable non-standard card bypass if saving a loyalty/gift card)".into(),
        ));
    }
    let (exp_month, exp_year) =
        validate_expiry_and_codes(input.exp_month, input.exp_year, input.cvv, input.pin)?;

    let brand = input
        .brand_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| detect_card_brand(&digits));
    let last4 = &digits[digits.len() - 4..];
    let cardholder = input.cardholder.trim();
    let blind_idx = compute_blind_index(vault_dek, CTX_VAULT_CARDS, title)?;

    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;

    let existing_by_title: Option<String> = tx
        .query_row(
            "SELECT id FROM vault_cards WHERE title_blind_idx = ?1",
            [&blind_idx],
            |r| r.get(0),
        )
        .optional()?;

    let (row_id, is_update) = match input.id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target_id) => {
            if let Some(ref conflict_id) = existing_by_title
                && conflict_id != target_id
            {
                return Err(VaultError::DuplicateEntry(title.to_string()));
            }
            (target_id.to_string(), true)
        }
        None => {
            if let Some(existing_id) = existing_by_title {
                if !input.overwrite {
                    return Err(VaultError::DuplicateEntry(title.to_string()));
                }
                (existing_id, true)
            } else {
                (Uuid::new_v4().to_string(), false)
            }
        }
    };

    let enc_title = encrypt_v3_field_b64(
        title,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("title", &row_id),
    )?;
    let enc_brand = encrypt_v3_field_b64(
        brand,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("brand", &row_id),
    )?;
    let enc_last4 = encrypt_v3_field_b64(
        last4,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("last4", &row_id),
    )?;
    let enc_cardholder = encrypt_v3_field_b64(
        cardholder,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("cardholder", &row_id),
    )?;
    let enc_number = encrypt_v3_field_b64(
        &digits,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("number", &row_id),
    )?;
    let enc_exp_month = encrypt_v3_field_b64(
        &exp_month,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("exp_month", &row_id),
    )?;
    let enc_exp_year = encrypt_v3_field_b64(
        &exp_year,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("exp_year", &row_id),
    )?;
    let enc_cvv = encrypt_v3_field_b64(
        input.cvv.trim(),
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("cvv", &row_id),
    )?;
    let enc_pin = encrypt_v3_field_b64(
        input.pin.trim(),
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("pin", &row_id),
    )?;
    let enc_notes = encrypt_v3_field_b64(
        input.notes,
        vault_dek,
        CTX_VAULT_CARDS,
        &card_aad("notes", &row_id),
    )?;

    let is_v3 = crate::sync_delta::is_v3_conn(&tx);
    if is_update {
        let affected = if is_v3 {
            let hlc = crate::sync_delta::fallback_hlc_now();
            tx.execute(
                "UPDATE vault_cards
                 SET enc_title = ?1, title_blind_idx = ?2, enc_brand = ?3, enc_last4 = ?4,
                     enc_cardholder = ?5, enc_number = ?6, enc_exp_month = ?7, enc_exp_year = ?8,
                     enc_cvv = ?9, enc_pin = ?10, enc_notes = ?11, crypto_version = 3,
                     updated_at = CURRENT_TIMESTAMP,
                     base_hlc = updated_hlc, updated_hlc = ?12, sync_rev = sync_rev + 1
                 WHERE id = ?13",
                params![
                    enc_title,
                    blind_idx,
                    enc_brand,
                    enc_last4,
                    enc_cardholder,
                    enc_number,
                    enc_exp_month,
                    enc_exp_year,
                    enc_cvv,
                    enc_pin,
                    enc_notes,
                    hlc,
                    row_id
                ],
            )?
        } else {
            tx.execute(
                "UPDATE vault_cards
                 SET enc_title = ?1, title_blind_idx = ?2, enc_brand = ?3, enc_last4 = ?4,
                     enc_cardholder = ?5, enc_number = ?6, enc_exp_month = ?7, enc_exp_year = ?8,
                     enc_cvv = ?9, enc_pin = ?10, enc_notes = ?11, crypto_version = 3,
                     updated_at = CURRENT_TIMESTAMP
                 WHERE id = ?12",
                params![
                    enc_title,
                    blind_idx,
                    enc_brand,
                    enc_last4,
                    enc_cardholder,
                    enc_number,
                    enc_exp_month,
                    enc_exp_year,
                    enc_cvv,
                    enc_pin,
                    enc_notes,
                    row_id
                ],
            )?
        };
        if affected == 0 {
            return Err(VaultError::NotFound(format!("card id={row_id} not found")));
        }
    } else if is_v3 {
        let hlc = crate::sync_delta::fallback_hlc_now();
        tx.execute(
            "INSERT INTO vault_cards (
                id, sync_uuid, enc_title, title_blind_idx, enc_brand, enc_last4, enc_cardholder,
                enc_number, enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes,
                crypto_version, created_at, updated_at, updated_hlc, sync_rev
             ) VALUES (
                ?1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 3,
                CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?13, 1
             )",
            params![
                row_id,
                enc_title,
                blind_idx,
                enc_brand,
                enc_last4,
                enc_cardholder,
                enc_number,
                enc_exp_month,
                enc_exp_year,
                enc_cvv,
                enc_pin,
                enc_notes,
                hlc
            ],
        )?;
    } else {
        tx.execute(
            "INSERT INTO vault_cards (
                id, enc_title, title_blind_idx, enc_brand, enc_last4, enc_cardholder,
                enc_number, enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes,
                crypto_version, created_at, updated_at
             ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 3, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP
             )",
            params![
                row_id,
                enc_title,
                blind_idx,
                enc_brand,
                enc_last4,
                enc_cardholder,
                enc_number,
                enc_exp_month,
                enc_exp_year,
                enc_cvv,
                enc_pin,
                enc_notes
            ],
        )?;
    }

    tx.commit()?;
    Ok(row_id)
}

/// List payment card summaries (never decrypts full PAN, CVV, or PIN).
pub fn list_card_summaries(db: &Database, vault_dek: &[u8; 32]) -> Result<Vec<CardSummary>> {
    let conn = db.lock_conn()?;
    let mut stmt = conn.prepare(
        "SELECT id, enc_title, enc_brand, enc_last4, enc_exp_month, enc_exp_year,
                enc_cardholder, updated_at
         FROM vault_cards
         ORDER BY created_at DESC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, String>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (id, enc_title, enc_brand, enc_last4, enc_m, enc_y, enc_holder, updated_at) = row?;
        let title = decrypt_v3_field_b64(
            &enc_title,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("title", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "<Encrypted Card>".into());
        let brand = decrypt_v3_field_b64(
            &enc_brand,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("brand", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "Card".into());
        let last4 = decrypt_v3_field_b64(
            &enc_last4,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("last4", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "••••".into());
        let exp_month = decrypt_v3_field_b64(
            &enc_m,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("exp_month", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "--".into());
        let exp_year = decrypt_v3_field_b64(
            &enc_y,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("exp_year", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_else(|_| "----".into());
        let cardholder = decrypt_v3_field_b64(
            &enc_holder,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("cardholder", &id),
        )
        .map(|z| z.to_string())
        .unwrap_or_default();

        out.push(CardSummary {
            id,
            title,
            brand,
            last4,
            exp_month,
            exp_year,
            cardholder,
            updated_at,
        });
    }
    out.sort_by_key(|c| c.title.to_lowercase());
    Ok(out)
}

/// Decrypt all fields of a single payment card on explicit user demand.
pub fn get_decrypted_card(db: &Database, vault_dek: &[u8; 32], id: &str) -> Result<DecryptedCard> {
    let conn = db.lock_conn()?;
    let row = conn
        .query_row(
            "SELECT enc_title, enc_brand, enc_last4, enc_cardholder, enc_number,
                    enc_exp_month, enc_exp_year, enc_cvv, enc_pin, enc_notes,
                    created_at, updated_at
             FROM vault_cards WHERE id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, String>(6)?,
                    r.get::<_, String>(7)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(9)?,
                    r.get::<_, String>(10)?,
                    r.get::<_, String>(11)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| VaultError::NotFound(format!("card id={id} not found")))?;

    let (
        enc_title,
        enc_brand,
        enc_last4,
        enc_holder,
        enc_number,
        enc_m,
        enc_y,
        enc_cvv,
        enc_pin,
        enc_notes,
        created_at,
        updated_at,
    ) = row;

    Ok(DecryptedCard {
        id: id.to_string(),
        title: decrypt_v3_field_b64(
            &enc_title,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("title", id),
        )?
        .to_string(),
        brand: decrypt_v3_field_b64(
            &enc_brand,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("brand", id),
        )?
        .to_string(),
        last4: decrypt_v3_field_b64(
            &enc_last4,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("last4", id),
        )?
        .to_string(),
        cardholder: decrypt_v3_field_b64(
            &enc_holder,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("cardholder", id),
        )?
        .to_string(),
        number: decrypt_v3_field_b64(
            &enc_number,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("number", id),
        )?,
        exp_month: decrypt_v3_field_b64(
            &enc_m,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("exp_month", id),
        )?
        .to_string(),
        exp_year: decrypt_v3_field_b64(
            &enc_y,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("exp_year", id),
        )?
        .to_string(),
        cvv: decrypt_v3_field_b64(&enc_cvv, vault_dek, CTX_VAULT_CARDS, &card_aad("cvv", id))?,
        pin: decrypt_v3_field_b64(&enc_pin, vault_dek, CTX_VAULT_CARDS, &card_aad("pin", id))?,
        notes: decrypt_v3_field_b64(
            &enc_notes,
            vault_dek,
            CTX_VAULT_CARDS,
            &card_aad("notes", id),
        )?,
        created_at,
        updated_at,
    })
}

/// Delete a card and cascade-delete all attached `entry_custom_fields` inside one transaction.
pub fn delete_card(db: &Database, id: &str) -> Result<bool> {
    let mut conn = db.lock_conn()?;
    let tx = conn.transaction()?;
    delete_custom_fields_on_tx(&tx, ParentKind::Card, id)?;
    let affected = tx.execute("DELETE FROM vault_cards WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(affected > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom_fields::{
        CustomFieldInput, CustomFieldType, ParentKind, list_custom_fields, replace_custom_fields,
    };
    use crate::passwords::{delete_password, save_password};
    use tempfile::TempDir;

    #[test]
    fn luhn_and_brand_detection_cover_major_networks() {
        assert!(is_luhn_valid("4111111111111111"));
        assert!(!is_luhn_valid("4111111111111112"));
        assert_eq!(detect_card_brand("4111111111111111"), "Visa");
        assert_eq!(detect_card_brand("5500000000000004"), "Mastercard");
        assert_eq!(detect_card_brand("2221000000000009"), "Mastercard");
        assert_eq!(detect_card_brand("378282246310005"), "Amex");
        assert_eq!(detect_card_brand("6070940000000007"), "RuPay");
        assert_eq!(detect_card_brand("6011111111111117"), "Discover");
    }

    #[test]
    fn cards_crud_cross_aad_tamper_resistance_and_cascade_delete() {
        let dir = TempDir::new().unwrap();
        let db = Database::open(dir.path().join("vault.db")).unwrap();
        let dek = [0x33u8; 32];

        let card_id = save_card(
            &db,
            &dek,
            CardInput {
                id: None,
                title: "HDFC Corporate Visa",
                cardholder: "Aarav Sharma",
                number: "4111-1111-1111-1111",
                exp_month: "08",
                exp_year: "28",
                cvv: "731",
                pin: "9421",
                notes: "Billing 400001",
                brand_override: None,
                skip_luhn_check: false,
                overwrite: false,
            },
        )
        .unwrap();

        let dup = save_card(
            &db,
            &dek,
            CardInput {
                id: None,
                title: "HDFC Corporate Visa",
                cardholder: "Aarav Sharma",
                number: "4111111111111111",
                exp_month: "08",
                exp_year: "2028",
                cvv: "731",
                pin: "",
                notes: "",
                brand_override: None,
                skip_luhn_check: false,
                overwrite: false,
            },
        );
        assert!(matches!(dup, Err(VaultError::DuplicateEntry(_))));

        let summaries = list_card_summaries(&db, &dek).unwrap();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].brand, "Visa");
        assert_eq!(summaries[0].last4, "1111");
        assert_eq!(summaries[0].exp_year, "2028");

        let dec = get_decrypted_card(&db, &dek, &card_id).unwrap();
        assert_eq!(dec.number.as_str(), "4111111111111111");
        assert_eq!(dec.cvv.as_str(), "731");
        assert_eq!(dec.pin.as_str(), "9421");

        // Custom fields attach & cascade-delete cleanly with card.
        replace_custom_fields(
            &db,
            &dek,
            ParentKind::Card,
            &card_id,
            &[CustomFieldInput {
                label: "SWIFT Code".into(),
                value: Zeroizing::new("HDFCINBB".into()),
                field_type: CustomFieldType::Text,
            }],
        )
        .unwrap();
        assert_eq!(
            list_custom_fields(&db, &dek, ParentKind::Card, &card_id)
                .unwrap()
                .len(),
            1
        );

        // Cross-column ciphertext swap (number ciphertext copied into cvv column) MUST fail AAD check.
        {
            let conn = db.lock_conn().unwrap();
            let enc_num: String = conn
                .query_row(
                    "SELECT enc_number FROM vault_cards WHERE id = ?1",
                    [&card_id],
                    |r| r.get(0),
                )
                .unwrap();
            conn.execute(
                "UPDATE vault_cards SET enc_cvv = ?1 WHERE id = ?2",
                params![enc_num, card_id],
            )
            .unwrap();
        }
        assert!(get_decrypted_card(&db, &dek, &card_id).is_err());

        assert!(delete_card(&db, &card_id).unwrap());
        assert!(
            list_custom_fields(&db, &dek, ParentKind::Card, &card_id)
                .unwrap()
                .is_empty()
        );

        // Password cascade check too:
        let pid = save_password(&db, &dek, "stripe.com", "dev", "Pw!999888", "", false).unwrap();
        replace_custom_fields(
            &db,
            &dek,
            ParentKind::Password,
            &pid.to_string(),
            &[CustomFieldInput {
                label: "PIN".into(),
                value: Zeroizing::new("123456".into()),
                field_type: CustomFieldType::Hidden,
            }],
        )
        .unwrap();
        assert!(delete_password(&db, pid).unwrap());
        assert!(
            list_custom_fields(&db, &dek, ParentKind::Password, &pid.to_string())
                .unwrap()
                .is_empty()
        );
    }
}
