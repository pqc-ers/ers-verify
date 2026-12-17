//! Certificate names for display only.
//!
//! The verifier never calls this module: no verdict, reason or decision
//! depends on a display string. Certificates are identified by their
//! SHA-256 fingerprint; names help a person read the report. Path building
//! compares names with Bouncy Castle's `names_match`, K6, the signer
//! identifier and the CRL issuer compare DER encodings; none of them uses
//! these strings.
//!
//! A name is written as in RFC 4514, Section 2.1: the relative
//! distinguished names in reverse order, separated by `,`, the attributes
//! of a multi-valued one in DER order, separated by `+`. Only CN, L, ST,
//! O, OU, C, STREET, DC and UID have a short name (RFC 4514, Section 3);
//! every other attribute is its dotted OID with `#` and the hexadecimal
//! encoding of the whole value, a deliberate restriction of the
//! recommendation in RFC 4514, Section 2.3. Characters outside a small
//! Latin allowlist are escaped as `\XX` per UTF-8 octet.

use std::fmt::{self, Write};

use bouncycastle_pkix::asn1::{Encode, Writer};
use bouncycastle_pkix::x509::{AttributeValue, Certificate, Name, RelativeDistinguishedName};

use crate::der::fully_decode;

/// The names of a certificate, for display only.
#[derive(Debug, Clone)]
pub enum CertificateNames {
    /// The certificate decoded completely.
    Available {
        /// `tbsCertificate.subject`.
        subject: DisplayName,
        /// `tbsCertificate.issuer`.
        issuer: DisplayName,
        /// The content octets of `tbsCertificate.serialNumber` as encoded,
        /// a leading `00` included, in lowercase hexadecimal.
        serial_number: String,
    },
    /// The certificate does not decode completely, or a value of a known
    /// string type is invalid. No part of it is shown.
    Unavailable,
}

/// A distinguished name for display. It cannot be compared: names are
/// never identified by their display string. The name is held once, with
/// the end of each atomic unit (a plain character, an escape, the `\XX`
/// escapes of one character, or one octet of a `#hex` value, the `#` with
/// the first).
#[derive(Clone)]
pub struct DisplayName {
    text: String,
    /// Byte offsets in `text` at which a unit ends, ascending.
    ends: Vec<usize>,
}

/// The result of [`DisplayName::display_limited`].
#[derive(Debug, Clone)]
pub struct LimitedName {
    /// The name, cut between atomic units; not a complete RFC 4514 name
    /// when `truncated`.
    pub text: String,
    /// Whether units were left out.
    pub truncated: bool,
    /// The number of characters (code points) of the whole name.
    pub total_chars: usize,
}

impl DisplayName {
    /// The name with at most `max_chars` characters (code points), cut at
    /// the last unit boundary within the limit.
    pub fn display_limited(&self, max_chars: usize) -> LimitedName {
        let total_chars = self.text.chars().count();
        let limit = self
            .text
            .char_indices()
            .nth(max_chars)
            .map_or(self.text.len(), |(offset, _)| offset);
        let end = if limit == self.text.len() {
            limit
        } else {
            let within = self.ends.partition_point(|&end| end <= limit);
            within
                .checked_sub(1)
                .and_then(|index| self.ends.get(index))
                .copied()
                .unwrap_or(0)
        };
        LimitedName {
            text: self.text.get(..end).unwrap_or_default().to_owned(),
            truncated: end < self.text.len(),
            total_chars,
        }
    }
}

impl fmt::Display for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl fmt::Debug for DisplayName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DisplayName({:?})", self.text)
    }
}

/// The names of the certificate `der`, for display only. The verifier
/// never calls it. The certificate is decoded with `Certificate::from_der`
/// and `fully_decode`, every nested collection included; the extensions are
/// not decoded and the certificate is not encoded again (unlike the
/// candidate check). On any failure the result is
/// [`CertificateNames::Unavailable`].
pub fn describe_certificate(der: &[u8]) -> CertificateNames {
    let Ok(certificate) = Certificate::from_der(der) else {
        return CertificateNames::Unavailable;
    };
    if fully_decode(&certificate).is_err() {
        return CertificateNames::Unavailable;
    }
    let tbs = certificate.tbs();
    match (describe_name(&tbs.subject), describe_name(&tbs.issuer)) {
        (Some(subject), Some(issuer)) => CertificateNames::Available {
            subject,
            issuer,
            serial_number: to_hex(tbs.serial_number.as_bytes()),
        },
        _ => CertificateNames::Unavailable,
    }
}

/// The short names of RFC 4514, Section 3, by dotted OID.
const SHORT_NAMES: [(&str, &str); 9] = [
    ("2.5.4.3", "CN"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.10", "O"),
    ("2.5.4.11", "OU"),
    ("2.5.4.6", "C"),
    ("2.5.4.9", "STREET"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
];

/// `name` for display, or `None` if an element does not decode.
fn describe_name(name: &Name<'_>) -> Option<DisplayName> {
    let rdns: Vec<RelativeDistinguishedName<'_>> = name.iter().collect::<Result<_, _>>().ok()?;
    let mut out = Builder::default();
    for (index, rdn) in rdns.iter().rev().enumerate() {
        if index > 0 {
            out.plain(",");
        }
        for (index, attribute) in rdn.iter().enumerate() {
            let attribute = attribute.ok()?;
            if index > 0 {
                out.plain("+");
            }
            let oid = attribute.r#type.to_string();
            let short = SHORT_NAMES
                .iter()
                .find(|(dotted, _)| *dotted == oid)
                .map(|(_, short)| *short);
            match short {
                Some(short) => {
                    out.plain(short);
                    out.plain("=");
                    out.value(&attribute.value)?;
                }
                None => {
                    out.plain(&oid);
                    out.plain("=");
                    out.hex(&attribute.value)?;
                }
            }
        }
    }
    Some(DisplayName {
        text: out.text,
        ends: out.ends,
    })
}

/// Writes a name and records the end of each unit.
#[derive(Default)]
struct Builder {
    text: String,
    ends: Vec<usize>,
}

impl Builder {
    fn end_unit(&mut self) {
        self.ends.push(self.text.len());
    }

    /// Characters that need no escape, one unit each.
    fn plain(&mut self, text: &str) {
        for c in text.chars() {
            self.text.push(c);
            self.end_unit();
        }
    }

    /// A value of an attribute with a short name: text for the string
    /// types with characters, `#hex` of the whole encoding otherwise.
    fn value(&mut self, value: &AttributeValue<'_>) -> Option<()> {
        match value {
            AttributeValue::PrintableString(s) => self.chars(s.as_str().chars().map(Some)),
            AttributeValue::UTF8String(s) => self.chars(s.as_str().chars().map(Some)),
            AttributeValue::IA5String(s) => self.chars(s.as_str().chars().map(Some)),
            AttributeValue::BMPString(s) => self.chars(s.chars().map(Result::ok)),
            AttributeValue::UniversalString(s) => self.chars(s.chars().map(Result::ok)),
            AttributeValue::TeletexString(_) | AttributeValue::Unknown(_) => self.hex(value),
        }
    }

    /// RFC 4514, Section 2.4, with the Latin allowlist of this module: one
    /// unit per character. `None` for an undecodable character.
    fn chars(&mut self, chars: impl Iterator<Item = Option<char>>) -> Option<()> {
        let mut chars = chars.peekable();
        let mut first = true;
        while let Some(c) = chars.next() {
            let c = c?;
            let last = chars.peek().is_none();
            match c {
                '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                    self.text.push('\\');
                    self.text.push(c);
                }
                '#' if first => self.text.push_str("\\#"),
                ' ' if first || last => self.text.push_str("\\ "),
                c if is_plain(c) => self.text.push(c),
                c => {
                    let mut buffer = [0u8; 4];
                    for b in c.encode_utf8(&mut buffer).bytes() {
                        let _ = write!(self.text, "\\{b:02X}");
                    }
                }
            }
            self.end_unit();
            first = false;
        }
        Some(())
    }

    /// `#` and the lowercase hexadecimal encoding of the whole value (tag,
    /// length and contents), one unit per octet; `#` belongs to the first.
    fn hex(&mut self, value: &AttributeValue<'_>) -> Option<()> {
        let len = value.encoded_len().ok()?;
        let mut der = vec![0u8; len];
        let mut writer = Writer::new(&mut der);
        writer.write(value).ok()?;
        if writer.position() != len {
            return None;
        }
        for (index, b) in der.iter().enumerate() {
            if index == 0 {
                self.text.push('#');
            }
            let _ = write!(self.text, "{b:02x}");
            self.end_unit();
        }
        Some(())
    }
}

/// The characters shown as they are.
fn is_plain(c: char) -> bool {
    matches!(
        c,
        '\u{20}'..='\u{7E}'
            | '\u{C0}'..='\u{D6}'
            | '\u{D8}'..='\u{F6}'
            | '\u{F8}'..='\u{FF}'
            | '\u{100}'..='\u{17F}'
    )
}

fn to_hex(bytes: &[u8]) -> String {
    let mut hex = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CN=a\,b`: units C, N, =, a, `\,`, b.
    fn sample() -> DisplayName {
        let mut out = Builder::default();
        out.plain("CN=");
        out.chars("a,b".chars().map(Some)).unwrap();
        DisplayName {
            text: out.text,
            ends: out.ends,
        }
    }

    #[test]
    fn limited_cuts_before_an_escape() {
        let limited = sample().display_limited(5);
        assert_eq!(limited.text, "CN=a");
        assert!(limited.truncated);
        assert_eq!(limited.total_chars, 7);
        let limited = sample().display_limited(6);
        assert_eq!(limited.text, r"CN=a\,");
        assert!(limited.truncated);
        assert_eq!(sample().display_limited(0).text, "");
    }

    #[test]
    fn limited_keeps_a_name_within_the_limit() {
        let limited = sample().display_limited(7);
        assert_eq!(limited.text, r"CN=a\,b");
        assert!(!limited.truncated);
        assert_eq!(sample().to_string(), r"CN=a\,b");
    }

    #[test]
    fn undecodable_character_ends_the_name() {
        let mut out = Builder::default();
        assert_eq!(out.chars([Some('a'), None].into_iter()), None);
    }

    // The certificates are vectors of testvectors/tsp/ (generate.ps1).
    #[test]
    fn truncated_certificate_is_unavailable() {
        let der = include_bytes!("../testvectors/tsp/cert-name-truncated.der");
        assert!(matches!(
            describe_certificate(der),
            CertificateNames::Unavailable
        ));
    }

    #[test]
    fn complete_certificate_is_available() {
        let der = include_bytes!("../testvectors/tsp/cert-name-printable.der");
        assert!(matches!(
            describe_certificate(der),
            CertificateNames::Available { .. }
        ));
    }
}
