//! Complete JSON syntax for the public object, with unambiguous field names.
//! Extra metadata is allowed; duplicate keys and trailing data are rejected.

use crate::wire::{PublicJson, WireError};
use std::collections::BTreeSet;

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while matches!(self.bytes.get(self.pos), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.pos += 1;
        }
    }

    fn eat(&mut self, b: u8) -> bool {
        self.ws();
        if self.bytes.get(self.pos) == Some(&b) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn hex4(&mut self) -> Result<u32, WireError> {
        let mut n = 0;
        for _ in 0..4 {
            let digit = match self.bytes.get(self.pos) {
                Some(b @ b'0'..=b'9') => b - b'0',
                Some(b @ b'a'..=b'f') => b - b'a' + 10,
                Some(b @ b'A'..=b'F') => b - b'A' + 10,
                _ => return Err(WireError::Json),
            };
            n = n * 16 + u32::from(digit);
            self.pos += 1;
        }
        Ok(n)
    }

    fn string(&mut self) -> Result<String, WireError> {
        if !self.eat(b'"') {
            return Err(WireError::Json);
        }
        let mut out = Vec::new();
        loop {
            let b = *self.bytes.get(self.pos).ok_or(WireError::Json)?;
            self.pos += 1;
            match b {
                b'"' => return String::from_utf8(out).map_err(|_| WireError::Json),
                b'\\' => {
                    let escaped = *self.bytes.get(self.pos).ok_or(WireError::Json)?;
                    self.pos += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' => out.push(escaped),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut n = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&n) {
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(WireError::Json);
                                }
                                self.pos += 2;
                                let low = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err(WireError::Json);
                                }
                                n = 0x10000 + ((n - 0xd800) << 10) + low - 0xdc00;
                            }
                            let ch = char::from_u32(n).ok_or(WireError::Json)?;
                            out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return Err(WireError::Json),
                    }
                }
                0..=31 => return Err(WireError::Json),
                _ => out.push(b),
            }
        }
    }

    fn digits(&mut self) -> bool {
        let start = self.pos;
        while matches!(self.bytes.get(self.pos), Some(b'0'..=b'9')) {
            self.pos += 1;
        }
        self.pos != start
    }

    fn value(&mut self, depth: usize) -> Result<Option<String>, WireError> {
        if depth > 128 {
            return Err(WireError::Json);
        }
        self.ws();
        match self.bytes.get(self.pos) {
            Some(b'"') => return self.string().map(Some),
            Some(b'{') => {
                self.object(depth + 1)?;
            }
            Some(b'[') => {
                self.pos += 1;
                if !self.eat(b']') {
                    loop {
                        self.value(depth + 1)?;
                        if self.eat(b']') {
                            break;
                        }
                        if !self.eat(b',') {
                            return Err(WireError::Json);
                        }
                    }
                }
            }
            Some(b't' | b'f' | b'n') => {
                let literal: &[u8] = match self.bytes[self.pos] {
                    b't' => b"true",
                    b'f' => b"false",
                    _ => b"null",
                };
                if self.bytes.get(self.pos..self.pos + literal.len()) != Some(literal) {
                    return Err(WireError::Json);
                }
                self.pos += literal.len();
            }
            Some(b'-' | b'0'..=b'9') => {
                if self.bytes.get(self.pos) == Some(&b'-') {
                    self.pos += 1;
                }
                if self.bytes.get(self.pos) == Some(&b'0') {
                    self.pos += 1;
                } else if !self.digits() {
                    return Err(WireError::Json);
                }
                if self.bytes.get(self.pos) == Some(&b'.') {
                    self.pos += 1;
                    if !self.digits() {
                        return Err(WireError::Json);
                    }
                }
                if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
                    self.pos += 1;
                    if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                        self.pos += 1;
                    }
                    if !self.digits() {
                        return Err(WireError::Json);
                    }
                }
            }
            _ => return Err(WireError::Json),
        }
        Ok(None)
    }

    fn object(&mut self, depth: usize) -> Result<Vec<(String, Option<String>)>, WireError> {
        if depth > 128 || !self.eat(b'{') {
            return Err(WireError::Json);
        }
        let mut keys = BTreeSet::new();
        let mut fields = Vec::new();
        if !self.eat(b'}') {
            loop {
                let key = self.string()?;
                if !keys.insert(key.clone()) || !self.eat(b':') {
                    return Err(WireError::Json);
                }
                fields.push((key, self.value(depth)?));
                if self.eat(b'}') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(WireError::Json);
                }
            }
        }
        Ok(fields)
    }
}

pub(crate) fn parse(s: &str) -> Result<PublicJson, WireError> {
    let mut parser = Parser {
        bytes: s.as_bytes(),
        pos: 0,
    };
    let fields = parser.object(0)?;
    parser.ws();
    if parser.pos != s.len() {
        return Err(WireError::Json);
    }
    let mut program = None;
    let mut input = None;
    let mut output = None;
    for (key, value) in fields {
        match key.as_str() {
            "program" => program = value,
            "input" => input = value,
            "output" => output = value,
            _ => {}
        }
    }
    Ok(PublicJson {
        program_hex: program.ok_or(WireError::Json)?,
        input_hex: input.ok_or(WireError::Json)?,
        output_hex: output.ok_or(WireError::Json)?,
    })
}
