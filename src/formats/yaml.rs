use std::{iter::Peekable, sync::LazyLock};

use num_bigint::BigInt;
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, ScanError, Span};
use serde_json::{Map, Number};

use super::{FormatError, Kind, Problem, Value, child};

// Both the resulting value and the validator walk nested input. Bound depth
// before allocating a tree that could exhaust their stacks.
const MAX_DEPTH: usize = 128;

pub(super) fn parse(input: &str, expected: Option<Kind>) -> Result<Value, FormatError> {
    let mut reader = Reader {
        events: Parser::new_from_str(input).peekable(),
    };
    reader.expect(expected, "", Event::StreamStart)?;
    if !matches!(reader.next(expected, "")?, Event::DocumentStart(_)) {
        return Err(error(expected, "", "expected one YAML document"));
    }
    let value = reader.value(expected, "", 0)?;
    let kind = expected.or_else(|| value["kind"].as_str()?.parse().ok());
    reader.expect(kind, "", Event::DocumentEnd)?;
    reader.expect(kind, "", Event::StreamEnd)?;
    Ok(value)
}

struct Reader<I: Iterator> {
    events: Peekable<I>,
}

impl<'a, I: Iterator<Item = Result<(Event<'a>, Span), ScanError>>> Reader<I> {
    fn next(&mut self, kind: Option<Kind>, path: &str) -> Result<Event<'a>, FormatError> {
        self.events
            .next()
            .ok_or_else(|| error(kind, path, "unexpected end of YAML"))?
            .map(|(event, _)| event)
            .map_err(|err| error(kind, path, err.to_string()))
    }

    fn expect(
        &mut self,
        kind: Option<Kind>,
        path: &str,
        expected: Event<'_>,
    ) -> Result<(), FormatError> {
        if self.next(kind, path)? != expected {
            return Err(error(kind, path, "expected exactly one YAML document"));
        }
        Ok(())
    }

    fn end_of(&mut self, event: Event<'_>) -> bool {
        if matches!(self.events.peek(), Some(Ok((next, _))) if *next == event) {
            self.events.next();
            true
        } else {
            false
        }
    }

    fn value(
        &mut self,
        kind: Option<Kind>,
        path: &str,
        depth: usize,
    ) -> Result<Value, FormatError> {
        if depth > MAX_DEPTH {
            return Err(error(kind, path, "YAML nesting exceeds 128 levels"));
        }
        let event = self.next(kind, path)?;
        match event {
            Event::Alias(_) => Err(error(kind, path, "YAML aliases are forbidden")),
            Event::Scalar(_, _, _, Some(_))
            | Event::SequenceStart(_, Some(_))
            | Event::MappingStart(_, Some(_)) => Err(error(kind, path, "YAML tags are forbidden")),
            Event::Scalar(_, _, 1.., _)
            | Event::SequenceStart(1.., _)
            | Event::MappingStart(1.., _) => Err(error(kind, path, "YAML anchors are forbidden")),
            Event::Scalar(text, ScalarStyle::Plain, _, _) => plain(&text)
                .ok_or_else(|| error(kind, path, "floating-point numbers are forbidden")),
            Event::Scalar(text, _, _, _) => Ok(Value::String(text.into_owned())),
            Event::MappingStart(_, _) => self.mapping(kind, path, depth),
            Event::SequenceStart(_, _) => {
                let mut values = Vec::new();
                while !self.end_of(Event::SequenceEnd) {
                    let index = values.len();
                    values.push(self.value(kind, &format!("{path}/{index}"), depth + 1)?);
                }
                Ok(Value::Array(values))
            }
            _ => Err(error(kind, path, "expected a YAML value")),
        }
    }

    fn mapping(
        &mut self,
        mut kind: Option<Kind>,
        path: &str,
        depth: usize,
    ) -> Result<Value, FormatError> {
        let mut values = Map::new();
        while !self.end_of(Event::MappingEnd) {
            let Value::String(key) = self.value(kind, path, depth + 1)? else {
                return Err(error(kind, path, "map keys must be strings"));
            };
            let field = child(path, &key);
            if values.contains_key(&key) {
                return Err(error(kind, &field, "repeated map key"));
            }
            let value = self.value(kind, &field, depth + 1)?;
            if key == "kind"
                && (kind.is_none() && path.is_empty()
                    || kind == Some(Kind::Evidence) && path == "/document")
            {
                kind = value.as_str().and_then(|name| name.parse().ok()).or(kind);
            }
            values.insert(key, value);
        }
        Ok(Value::Object(values))
    }
}

fn error(kind: Option<Kind>, path: &str, message: impl Into<String>) -> FormatError {
    FormatError::new(kind, path, Problem::Yaml, message)
}

static DECIMAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[+-]?[0-9]+$").unwrap());
static OCTAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^0o[0-7]+$").unwrap());
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^0x[0-9a-fA-F]+$").unwrap());
static FLOAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[+-]?(?:\.[0-9]+|[0-9]+(?:\.[0-9]*)?)(?:[eE][+-]?[0-9]+)?|[+-]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$").unwrap()
});

fn plain(text: &str) -> Option<Value> {
    match text {
        "" | "~" | "null" | "Null" | "NULL" => Some(Value::Null),
        "true" | "True" | "TRUE" => Some(Value::Bool(true)),
        "false" | "False" | "FALSE" => Some(Value::Bool(false)),
        _ if DECIMAL.is_match(text) => Some(integer(text, 10)),
        _ if OCTAL.is_match(text) => Some(integer(&text[2..], 8)),
        _ if HEX.is_match(text) => Some(integer(&text[2..], 16)),
        _ if FLOAT.is_match(text) => None,
        _ => Some(Value::String(text.into())),
    }
}

fn integer(text: &str, radix: u32) -> Value {
    let exact = BigInt::parse_bytes(text.as_bytes(), radix).expect("matched an integer");
    Value::Number(
        exact
            .to_string()
            .parse::<Number>()
            .expect("decimal integer fits JSON"),
    )
}
