//! JSON Lines for `--json`: one object per line, each with a `type` first.
//!
//! The output is flat and small and nothing here reads JSON back, so the encoder is this file
//! rather than a dependency of a protocol library.

use std::fmt::Write as _;

use iec61850_kit::Quality;
use iec61850_kit::common::{Source, UtcTime, Validity};
use iec61850_kit::proto::data::Value;
use iec61850_kit::proto::sv::ChannelValue;

/// An object under construction. The keys are this crate's own literals and need no escaping.
pub struct Object(String);

impl Object {
    /// A line of output: an object that says what it is.
    pub fn line(kind: &str) -> Object {
        Object(String::from("{")).str("type", kind)
    }

    /// An object inside a line.
    pub fn nested() -> Object {
        Object(String::from("{"))
    }

    /// `text` has to be JSON already.
    pub fn raw(mut self, key: &str, text: &str) -> Object {
        let comma = if self.0.len() > 1 { "," } else { "" };
        let _ = write!(self.0, "{comma}\"{key}\":{text}");
        self
    }

    pub fn str(self, key: &str, text: &str) -> Object {
        self.raw(key, &string(text))
    }

    pub fn int(self, key: &str, n: impl TryInto<i128>) -> Object {
        self.raw(key, &n.try_into().map_or_else(|_| String::from("null"), |n| n.to_string()))
    }

    pub fn float(self, key: &str, x: f64) -> Object {
        self.raw(key, &float(x))
    }

    pub fn bool(self, key: &str, b: bool) -> Object {
        self.raw(key, if b { "true" } else { "false" })
    }

    /// The field, or no field: an absent value is left out rather than written as `null`.
    pub fn maybe<T>(self, value: Option<T>, add: impl FnOnce(Object, T) -> Object) -> Object {
        match value {
            Some(v) => add(self, v),
            None => self,
        }
    }

    pub fn end(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

pub fn string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// JSON has no infinity and no NaN; both are `null`.
pub fn float(x: f64) -> String {
    if x.is_finite() { x.to_string() } else { String::from("null") }
}

/// Printed as the `f32` it is: `0.1`, not the `f64` nearest to it.
fn float32(x: f32) -> String {
    if x.is_finite() { x.to_string() } else { String::from("null") }
}

pub fn array(items: impl IntoIterator<Item = String>) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// The time as text; its quality follows only when there is something to say.
fn time(t: UtcTime) -> String {
    string(&t.to_string())
}

/// A decoded MMS value: the name of its type, and the value. The members of a structure or an
/// array are plain values in order, because MMS sends them without names.
pub fn value(v: &Value) -> (&'static str, String) {
    match v {
        Value::Boolean(b) => ("boolean", b.to_string()),
        Value::Integer(i) => ("integer", i.to_string()),
        Value::Unsigned(u) => ("unsigned", u.to_string()),
        Value::Float32(f) => ("float32", float32(*f)),
        Value::Float64(f) => ("float64", float(*f)),
        Value::VisibleString(s) => ("visible-string", string(s)),
        Value::MmsString(s) => ("mms-string", string(s)),
        Value::UtcTime(t) => ("utc-time", time(*t)),
        Value::BitString { unused, bytes } => {
            let mut bits = bytes.iter().fold(String::new(), |mut out, b| {
                let _ = write!(out, "{b:08b}");
                out
            });
            bits.truncate(bits.len().saturating_sub(usize::from(*unused)));
            ("bit-string", string(&bits))
        }
        Value::OctetString(b) => ("octet-string", string(&hex(b))),
        Value::BinaryTime(b) => ("binary-time", string(&hex(b))),
        Value::Array(m) => ("array", array(m.iter().map(|v| value(v).1))),
        Value::Structure(m) => ("structure", array(m.iter().map(|v| value(v).1))),
        Value::Other { bytes, .. } => ("other", string(&hex(bytes))),
    }
}

/// One sampled-value channel.
pub fn channel(v: ChannelValue) -> String {
    match v {
        ChannelValue::Boolean(b) => b.to_string(),
        ChannelValue::Int(i) => i.to_string(),
        ChannelValue::Unsigned(u) => u.to_string(),
        ChannelValue::Float(f) => float(f),
        ChannelValue::Quality(q) => quality(q),
        ChannelValue::Timestamp(t) => time(t),
        other => string(&format!("{other:?}")),
    }
}

/// `{"validity":"good","flags":[]}`, with the flags under their standard names.
fn quality(q: Quality) -> String {
    let validity = match q.validity {
        Validity::Good => "good",
        Validity::Invalid => "invalid",
        Validity::Reserved => "reserved",
        Validity::Questionable => "questionable",
    };
    let flags = [
        (q.overflow, "overflow"),
        (q.out_of_range, "outOfRange"),
        (q.bad_reference, "badReference"),
        (q.oscillatory, "oscillatory"),
        (q.failure, "failure"),
        (q.old_data, "oldData"),
        (q.inconsistent, "inconsistent"),
        (q.inaccurate, "inaccurate"),
        (q.source == Source::Substituted, "substituted"),
        (q.test, "test"),
        (q.operator_blocked, "operatorBlocked"),
        (q.derived, "derived"),
    ];
    Object::nested().str("validity", validity).raw("flags", &array(flags.iter().filter(|(on, _)| *on).map(|(_, name)| string(name)))).end()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_the_wire_cannot_break_a_line() {
        assert_eq!(string("a\"b\\c\nd\u{1}é"), "\"a\\\"b\\\\c\\nd\\u0001é\"");
    }

    #[test]
    fn a_number_json_does_not_have_is_null() {
        assert_eq!(float(1.5), "1.5");
        assert_eq!(float(f64::NAN), "null");
        assert_eq!(value(&Value::Float32(f32::INFINITY)), ("float32", String::from("null")));
        assert_eq!(value(&Value::Float32(0.1)).1, "0.1");
    }

    #[test]
    fn values_keep_their_shape() {
        let v = Value::Structure(vec![Value::Boolean(true), Value::BitString { unused: 6, bytes: vec![0x80] }, Value::OctetString(vec![1, 0xAB])]);
        assert_eq!(value(&v), ("structure", String::from("[true,\"10\",\"01ab\"]")));
        let q = Quality { validity: Validity::Questionable, old_data: true, ..Quality::GOOD };
        assert_eq!(quality(q), "{\"validity\":\"questionable\",\"flags\":[\"oldData\"]}");
    }

    #[test]
    fn an_object_is_one_line() {
        let o = Object::line("x").int("n", 3usize).float("f", 0.5).bool("b", false).maybe(None::<u8>, |o, v| o.int("gone", v)).end();
        assert_eq!(o, "{\"type\":\"x\",\"n\":3,\"f\":0.5,\"b\":false}");
    }
}
