// 3DS Presence — Discord Rich Presence for Nintendo 3DS
// Copyright (C) 2026 3DS Presence - LeonLeBreton
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

use uuid::Uuid;

use crate::response::{error_response, AppError};
use crate::session::LogoutSleep;

/// Max length of a UUID string (36 chars).
pub const UUID_MAX_LEN: usize = 36;

/// Expected length of `auth_hex`: 48 bytes → 96 hex chars.
pub const AUTH_HEX_LEN: usize = 96;

/// Expected length of `cipher_hex`: 16 bytes → 32 hex chars.
pub const CIPHER_HEX_LEN: usize = 32;

/// Expected length of AES key hex: 32 bytes → 64 hex chars.
pub const AES_KEY_HEX_LEN: usize = 64;

/// Expected length of a title ID: 16 hex chars.
pub const TITLEID_LEN: usize = 16;

/// Max length of a game name (512 chars).
pub const NAME_MAX_LEN: usize = 512;

/// Max length of a publisher name (256 chars).
pub const PUBLISHER_MAX_LEN: usize = 256;

/// Max length of extra info (1024 chars).
pub const EXTRA_MAX_LEN: usize = 1024;

/// Max length of a Mii hex string (192 chars).
pub const MII_MAX_LEN: usize = 192;

/// Max length of a Discord `OAuth2` code.
pub const CODE_MAX_LEN: usize = 128;

/// Expected length of the `OAuth2` `state` value (32 hex chars).
pub const STATE_LEN: usize = 32;

/// Max length of a Cloudflare Turnstile token.
pub const TURNSTILE_TOKEN_MAX_LEN: usize = 2048;

/// Build an "invalid field" error with a given message for a given field.
fn field_error(field_name: &str, message: &str) -> AppError {
    AppError(Box::new(error_response(
        400,
        &format!("invalid_{field_name}"),
        message,
    )))
}

/// Build a "too long" error for a field.
fn too_long_error(field_name: &str, max_len: usize) -> AppError {
    field_error(
        field_name,
        &format!("{field_name} too long (max {max_len} characters)"),
    )
}

/// Build a "not hex" error for a field.
fn not_hex_error(field_name: &str) -> AppError {
    field_error(
        field_name,
        &format!("{field_name} must contain only hex characters"),
    )
}

/// Check that every char is a hex digit.
fn check_hex_chars(value: &str, field_name: &str) -> Result<(), AppError> {
    if !value.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(not_hex_error(field_name));
    }
    Ok(())
}

/// Check a hex string is exactly `expected_len` chars and valid hex.
fn check_hex_exact(value: &str, expected_len: usize, field_name: &str) -> Result<(), AppError> {
    if value.len() != expected_len {
        return Err(field_error(
            field_name,
            &format!("{field_name} must be exactly {expected_len} hex characters"),
        ));
    }
    check_hex_chars(value, field_name)
}

/// Check that a non-empty string does not exceed `max_len`.
fn check_max_len(value: &str, max_len: usize, field_name: &str) -> Result<(), AppError> {
    if value.is_empty() {
        return Err(AppError(Box::new(error_response(
            400,
            &format!("missing_{field_name}"),
            &format!("{field_name} is required"),
        ))));
    }
    if value.len() > max_len {
        return Err(too_long_error(field_name, max_len));
    }
    Ok(())
}

/// Validate a UUID string (max 36 chars) and return the parsed `Uuid`.
pub fn validate_uuid(uuid: &str) -> Result<Uuid, AppError> {
    check_max_len(uuid, UUID_MAX_LEN, "uuid")?;
    Uuid::parse_str(uuid).map_err(|_| {
        AppError(Box::new(error_response(
            400,
            "invalid_uuid",
            "Invalid UUID format",
        )))
    })
}

/// Validate an `auth_hex` string (exactly 96 hex chars) and return it.
pub fn validate_auth_hex(hex: &str) -> Result<&str, AppError> {
    check_hex_exact(hex, AUTH_HEX_LEN, "auth_hex")?;
    Ok(hex)
}

/// Validate a `cipher_hex` string (exactly 32 hex chars) and return it.
pub fn validate_cipher_hex(hex: &str) -> Result<&str, AppError> {
    check_hex_exact(hex, CIPHER_HEX_LEN, "cipher_hex")?;
    Ok(hex)
}

/// Validate an AES key hex string (exactly 64 hex chars) and return it.
pub fn validate_aes_key_hex(hex: &str) -> Result<&str, AppError> {
    check_hex_exact(hex, AES_KEY_HEX_LEN, "aes_key_hex")?;
    Ok(hex)
}

/// Validate a title ID (exactly 16 hex chars if present).
/// Returns `Ok(None)` if the field is absent.
pub fn validate_titleid(titleid: Option<String>) -> Result<Option<String>, AppError> {
    if let Some(ref t) = titleid {
        check_hex_exact(t, TITLEID_LEN, "titleid")?;
    }
    Ok(titleid)
}

/// Validate a game name (max 512 chars, non-empty if present).
/// Returns `Ok(None)` if the field is absent.
pub fn validate_name(name: Option<String>) -> Result<Option<String>, AppError> {
    if let Some(ref n) = name {
        check_max_len(n, NAME_MAX_LEN, "name")?;
    }
    Ok(name)
}

/// Validate a publisher name (max 256 chars, non-empty if present).
/// Returns `Ok(None)` if the field is absent.
pub fn validate_publisher(publisher: Option<String>) -> Result<Option<String>, AppError> {
    if let Some(ref p) = publisher {
        check_max_len(p, PUBLISHER_MAX_LEN, "publisher")?;
    }
    Ok(publisher)
}

/// Validate extra data (max 1024 chars, optional) and return it.
pub fn validate_extra(extra: Option<String>) -> Result<Option<String>, AppError> {
    if let Some(ref e) = extra {
        if e.len() > EXTRA_MAX_LEN {
            return Err(too_long_error("extra", EXTRA_MAX_LEN));
        }
    }
    Ok(extra)
}

/// Validate a Mii hex string (max 192 hex chars, optional) and return it.
/// Empty or invalid Miis are silently treated as `None`.
pub fn validate_mii(mii: Option<String>) -> Result<Option<String>, AppError> {
    let mii = mii.filter(|m| !m.is_empty());
    if let Some(ref m) = mii {
        if m.len() > MII_MAX_LEN {
            return Err(too_long_error("mii", MII_MAX_LEN));
        }
        check_hex_chars(m, "mii")?;
    }
    Ok(mii)
}

/// Validate a Discord `OAuth2` code (max 128 chars, non-empty) and return it.
pub fn validate_code(code: &str) -> Result<&str, AppError> {
    check_max_len(code, CODE_MAX_LEN, "code")?;
    Ok(code)
}

/// Validate an `OAuth2` `state` value (exactly 32 hex chars) and return it.
pub fn validate_state(state: &str) -> Result<&str, AppError> {
    check_hex_exact(state, STATE_LEN, "state")?;
    Ok(state)
}

/// Validate the optional logout `sleep` flag.
///
/// Absent or empty means a regular logout, `0` an explicit regular logout and
/// `1` a sleep logout. Anything else is rejected.
pub fn validate_sleep_flag(sleep: Option<&str>) -> Result<LogoutSleep, AppError> {
    match sleep.map(str::trim) {
        None | Some("") => Ok(LogoutSleep::Omitted),
        Some("0") => Ok(LogoutSleep::Disabled),
        Some("1") => Ok(LogoutSleep::Enabled),
        Some(_) => Err(field_error(
            "sleep",
            "sleep must be \"1\" or \"0\" when present",
        )),
    }
}

/// Validate a Cloudflare Turnstile token (non-empty, max 2048 chars).
pub fn validate_turnstile_token(token: &str) -> Result<&str, AppError> {
    check_max_len(token, TURNSTILE_TOKEN_MAX_LEN, "turnstile_token")?;
    Ok(token)
}
