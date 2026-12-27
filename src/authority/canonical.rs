//! Appendix B.4 projections and canonical JSON for the Appendix A data model.

use std::fmt::{self, Write};

use serde_json::{Number, Value};
use sha2::{Digest, Sha256};

#[derive(Debug, Eq, PartialEq)]
pub enum CanonicalError {
    ExpectedObject,
    MissingRequestField(&'static str),
    UnrepresentableInteger,
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ExpectedObject => formatter.write_str("expected a document object"),
            Self::MissingRequestField(field) => write!(formatter, "missing request field {field}"),
            Self::UnrepresentableInteger => {
                formatter.write_str("number cannot be carried as an exact ADF integer in RFC 8785")
            }
        }
    }
}

impl std::error::Error for CanonicalError {}

/// Render the document with only the three root-level omissions in B.4.
pub fn canonical_document(document: &Value) -> Result<String, CanonicalError> {
    let object = document.as_object().ok_or(CanonicalError::ExpectedObject)?;
    let members = object
        .iter()
        .map(|(key, value)| (key.as_str(), value))
        .filter(|(key, _)| !matches!(*key, "state" | "signatures" | "signature"));
    let mut output = String::new();
    write_object(&mut output, members, write_integer)?;
    Ok(output)
}

/// Project the four supplied request values, including null if supplied.
pub fn canonical_request(request: &Value) -> Result<String, CanonicalError> {
    let request = request.as_object().ok_or(CanonicalError::ExpectedObject)?;
    let members = ["action_type", "target", "arguments", "findings"]
        .into_iter()
        .map(|field| {
            request
                .get(field)
                .map(|value| (field, value))
                .ok_or(CanonicalError::MissingRequestField(field))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut output = String::new();
    write_object(&mut output, members, write_integer)?;
    Ok(output)
}

pub fn document_hash(document: &Value) -> Result<String, CanonicalError> {
    Ok(sha256(canonical_document(document)?.as_bytes()))
}

pub fn request_hash(request: &Value) -> Result<String, CanonicalError> {
    Ok(sha256(canonical_request(request)?.as_bytes()))
}

/// Preserve the data around any number that cannot be signed as an exact ADF
/// integer. Only use this for request values that the gate already refused.
pub(crate) fn null_unrepresentable_numbers(value: &mut Value) -> bool {
    let mut changed = false;
    match value {
        Value::Number(number) if write_integer(&mut String::new(), number).is_err() => {
            *value = Value::Null;
            changed = true;
        }
        Value::Array(values) => {
            for entry in values {
                changed |= null_unrepresentable_numbers(entry);
            }
        }
        Value::Object(values) => {
            for entry in values.values_mut() {
                changed |= null_unrepresentable_numbers(entry);
            }
        }
        _ => {}
    }
    changed
}

pub fn sha256(bytes: &[u8]) -> String {
    let mut hash = String::with_capacity(71);
    hash.push_str("sha256:");
    for byte in Sha256::digest(bytes) {
        write!(hash, "{byte:02x}").expect("writing to a String is infallible");
    }
    hash
}

#[cfg(feature = "l10")]
pub(crate) fn canonical_json(value: &Value) -> Result<String, CanonicalError> {
    let mut output = String::new();
    write_value(&mut output, value, write_json_number)?;
    Ok(output)
}

#[cfg(feature = "l10")]
fn write_json_number(output: &mut String, number: &Number) -> Result<(), CanonicalError> {
    let value = number
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or(CanonicalError::UnrepresentableInteger)?;
    let mut buffer = ryu_js::Buffer::new();
    output.push_str(if value == 0.0 {
        "0"
    } else {
        buffer.format_finite(value)
    });
    Ok(())
}

type NumberWriter = fn(&mut String, &Number) -> Result<(), CanonicalError>;

fn write_object<'a>(
    output: &mut String,
    members: impl IntoIterator<Item = (&'a str, &'a Value)>,
    number: NumberWriter,
) -> Result<(), CanonicalError> {
    let mut members: Vec<_> = members.into_iter().collect();
    // RFC 8785 compares the unescaped UTF-16 code units of property names.
    members.sort_unstable_by(|(left, _), (right, _)| left.encode_utf16().cmp(right.encode_utf16()));
    output.push('{');
    for (index, (key, value)) in members.into_iter().enumerate() {
        if index != 0 {
            output.push(',');
        }
        write_string(output, key);
        output.push(':');
        write_value(output, value, number)?;
    }
    output.push('}');
    Ok(())
}

fn write_string(output: &mut String, value: &str) {
    output
        .push_str(&serde_json::to_string(value).expect("a Rust string is valid JSON string data"));
}

fn write_value(
    output: &mut String,
    value: &Value,
    number: NumberWriter,
) -> Result<(), CanonicalError> {
    match value {
        Value::Null => output.push_str("null"),
        Value::Bool(value) => output.push_str(if *value { "true" } else { "false" }),
        Value::Number(value) => number(output, value)?,
        Value::String(value) => write_string(output, value),
        Value::Array(values) => {
            output.push('[');
            for (index, value) in values.iter().enumerate() {
                if index != 0 {
                    output.push(',');
                }
                write_value(output, value, number)?;
            }
            output.push(']');
        }
        Value::Object(values) => {
            write_object(
                output,
                values.iter().map(|(key, value)| (key.as_str(), value)),
                number,
            )?;
        }
    }
    Ok(())
}

fn write_integer(output: &mut String, number: &Number) -> Result<(), CanonicalError> {
    let decimal = number.as_str().trim_start_matches('-');
    if !decimal.bytes().all(|digit| digit.is_ascii_digit()) {
        return Err(CanonicalError::UnrepresentableInteger);
    }
    let value = number
        .as_f64()
        .filter(|value| value.is_finite())
        .ok_or(CanonicalError::UnrepresentableInteger)?;
    let mut buffer = ryu_js::Buffer::new();
    let rendered = buffer.format_finite(value);
    // Intake preserves arbitrary-size integers. Refuse any change to their
    // decimal value during JCS serialization, which could give two distinct
    // signed inputs the same bytes. Strip only scientific notation to compare.
    let exact = if let Some((significand, exponent)) = rendered.split_once("e+") {
        let exponent: usize = exponent.parse().expect("positive exponent from Ryu");
        let fractional_digits = significand
            .split_once('.')
            .map_or(0, |(_, tail)| tail.len());
        let mut decimal = significand.replace('.', "");
        decimal.extend(std::iter::repeat_n('0', exponent - fractional_digits));
        number.as_str() == decimal
    } else {
        number.as_str() == rendered || number.as_str() == "-0" && rendered == "0"
    };
    if !exact {
        return Err(CanonicalError::UnrepresentableInteger);
    }
    output.push_str(rendered);
    Ok(())
}
