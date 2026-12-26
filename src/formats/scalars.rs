use std::{net::IpAddr, sync::LazyLock};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::{DateTime, Timelike};
use regex::Regex;

use super::schema::Mode;

pub(super) fn matches(format: &str, text: &str, mode: Mode) -> bool {
    let illustrative = mode.allows_abbreviations();
    match format {
        "adf-identifier" => identifier(text),
        "adf-typed-identifier" => typed_identifier(text),
        "adf-person" => prefixed(text, &["person"]),
        "adf-agent" => prefixed(text, &["agent"]),
        "adf-requester" => requester(text),
        "adf-restrictor" => prefixed(text, &["person", "component"]),
        "adf-source" => prefixed(text, &["source"]),
        "adf-ip" => ip(text),
        "adf-address" => text.strip_prefix("ip_address:").is_some_and(ip),
        "adf-utc-second" => utc_second(text),
        "adf-duration" => duration(text),
        "adf-sha256" => hash(text, illustrative),
        "adf-ssh-signature" => signature(text, illustrative),
        "adf-ssh-public-key" => public_key(text, illustrative),
        _ => unreachable!("unknown schema format {format}"),
    }
}

pub(crate) fn identifier(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'_')
        })
}

pub(crate) fn typed_identifier(text: &str) -> bool {
    text.split_once(':').is_some_and(|(prefix, id)| {
        if prefix == "ip_address" {
            ip(id)
        } else {
            identifier(prefix) && identifier(id)
        }
    })
}

pub(crate) fn requester(text: &str) -> bool {
    prefixed(text, &["agent", "person", "component"])
}

fn prefixed(text: &str, prefixes: &[&str]) -> bool {
    text.split_once(':')
        .is_some_and(|(prefix, id)| prefixes.contains(&prefix) && identifier(id))
}

fn ip(text: &str) -> bool {
    text.parse::<IpAddr>()
        .is_ok_and(|address| address.to_string() == text)
}

static UTC_SECOND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}[Tt][0-9]{2}:[0-9]{2}:[0-9]{2}(?:[Zz]|\+00:00)$")
        .unwrap()
});

pub(crate) fn utc_second(text: &str) -> bool {
    UTC_SECOND.is_match(text)
        && DateTime::parse_from_rfc3339(text).is_ok_and(|instant| {
            // Chrono models :60 as a fractional part on :59.
            instant.nanosecond() == 0 || instant.hour() == 23 && instant.minute() == 59
        })
}

pub(crate) fn duration(text: &str) -> bool {
    text.split_at_checked(text.len().saturating_sub(1))
        .is_some_and(|(digits, unit)| {
            matches!(unit, "s" | "m" | "h" | "d")
                && !digits.is_empty()
                && digits.bytes().all(|byte| byte.is_ascii_digit())
        })
}

pub(crate) fn sha256_digest(text: &str) -> bool {
    hash(text, false)
}

fn hash(text: &str, illustrative: bool) -> bool {
    let Some(digits) = text.strip_prefix("sha256:") else {
        return false;
    };
    let lower_hex = |value: &str| {
        value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    if illustrative && let Some((head, tail)) = digits.split_once("...") {
        return !head.is_empty()
            && !tail.is_empty()
            && head.len() + tail.len() < 64
            && lower_hex(head)
            && lower_hex(tail);
    }
    digits.len() == 64 && lower_hex(digits)
}

fn signature(text: &str, illustrative: bool) -> bool {
    const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
    const END: &str = "-----END SSH SIGNATURE-----";
    if illustrative && text == "-----BEGIN SSH SIGNATURE----- ..." {
        return true;
    }
    let mut lines = text.lines();
    if lines.next() != Some(BEGIN) || lines.next_back() != Some(END) {
        return false;
    }
    let Ok(bytes) = STANDARD.decode(lines.collect::<String>()) else {
        return false;
    };
    let Some(mut payload) = bytes.strip_prefix(b"SSHSIG\0\0\0\x01") else {
        return false;
    };
    // PROTOCOL.sshsig: public key, namespace, reserved, hash algorithm, signature.
    let fields: Option<Vec<_>> = (0..5).map(|_| ssh_string(&mut payload)).collect();
    fields.is_some_and(|fields| {
        payload.is_empty()
            && [0, 1, 3, 4]
                .into_iter()
                .all(|index| !fields[index].is_empty())
    })
}

fn public_key(text: &str, illustrative: bool) -> bool {
    let mut fields = text.split_ascii_whitespace();
    let (Some(algorithm), Some(encoded)) = (fields.next(), fields.next()) else {
        return false;
    };
    if !["ssh-", "ecdsa-", "sk-"]
        .iter()
        .any(|prefix| algorithm.starts_with(prefix))
    {
        return false;
    }
    if illustrative && let Some(prefix) = encoded.strip_suffix("...") {
        return prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
            && !prefix.is_empty();
    }
    let Ok(bytes) = STANDARD.decode(encoded) else {
        return false;
    };
    let mut payload = bytes.as_slice();
    ssh_string(&mut payload) == Some(algorithm.as_bytes()) && !payload.is_empty()
}

fn ssh_string<'a>(payload: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = payload.split_at_checked(4)?;
    let length = u32::from_be_bytes(length.try_into().ok()?) as usize;
    let (value, rest) = rest.split_at_checked(length)?;
    *payload = rest;
    Some(value)
}
