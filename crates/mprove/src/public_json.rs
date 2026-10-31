//! Strict JSON syntax for the public instance, with no dependency or transcript change.
//! Known fields must be unique strings; extra JSON values may be ignored.

pub(crate) fn fields(text: &str) -> Result<[String; 3], ()> {
    let mut p = Parser { text, pos: 0 };
    p.token(b'{')?;
    let mut fields: [Option<String>; 3] = [None, None, None];
    let mut keys = std::collections::HashSet::new();
    p.ws();
    if !p.eat(b'}') {
        loop {
            let key = p.string()?;
            if !keys.insert(key.clone()) { return Err(()); }
            p.token(b':')?;
            let value = p.value(0)?;
            if let Some(i) = ["program", "input", "output"].iter().position(|&s| s == key) {
                fields[i] = Some(value.ok_or(())?);
            }
            p.ws();
            if p.eat(b'}') { break; }
            p.token(b',')?;
        }
    }
    p.ws();
    if p.pos != text.len() { return Err(()); }
    let [program, input, output] = fields;
    Ok([program.ok_or(())?, input.ok_or(())?, output.ok_or(())?])
}

struct Parser<'a> { text: &'a str, pos: usize }

impl Parser<'_> {
    fn peek(&self) -> Option<u8> { self.text.as_bytes().get(self.pos).copied() }
    fn eat(&mut self, b: u8) -> bool {
        if self.peek() == Some(b) { self.pos += 1; true } else { false }
    }
    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) { self.pos += 1; }
    }
    fn token(&mut self, b: u8) -> Result<(), ()> {
        self.ws();
        if self.eat(b) { Ok(()) } else { Err(()) }
    }
    fn hex4(&mut self) -> Result<u32, ()> {
        let mut x = 0;
        for _ in 0..4 {
            let b = self.peek().ok_or(())?;
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(()),
            };
            x = (x << 4) | digit as u32;
            self.pos += 1;
        }
        Ok(x)
    }
    fn string(&mut self) -> Result<String, ()> {
        self.token(b'"')?;
        let mut out = String::new();
        loop {
            match self.peek().ok_or(())? {
                b'"' => { self.pos += 1; return Ok(out); }
                b'\\' => {
                    self.pos += 1;
                    let escape = self.peek().ok_or(())?;
                    self.pos += 1;
                    out.push(match escape {
                        b'"' => '"', b'\\' => '\\', b'/' => '/',
                        b'b' => '\u{8}', b'f' => '\u{c}', b'n' => '\n',
                        b'r' => '\r', b't' => '\t',
                        b'u' => {
                            let mut x = self.hex4()?;
                            if (0xd800..=0xdbff).contains(&x) {
                                if !self.eat(b'\\') || !self.eat(b'u') { return Err(()); }
                                let lo = self.hex4()?;
                                if !(0xdc00..=0xdfff).contains(&lo) { return Err(()); }
                                x = 0x10000 + ((x - 0xd800) << 10) + lo - 0xdc00;
                            }
                            char::from_u32(x).ok_or(())?
                        }
                        _ => return Err(()),
                    });
                }
                0..=31 => return Err(()),
                _ => {
                    let c = self.text[self.pos..].chars().next().ok_or(())?;
                    self.pos += c.len_utf8();
                    out.push(c);
                }
            }
        }
    }
    fn value(&mut self, depth: usize) -> Result<Option<String>, ()> {
        if depth > 64 { return Err(()); }
        self.ws();
        match self.peek().ok_or(())? {
            b'"' => return self.string().map(Some),
            b'{' => {
                self.pos += 1;
                self.ws();
                if !self.eat(b'}') {
                    loop {
                        self.string()?;
                        self.token(b':')?;
                        self.value(depth + 1)?;
                        self.ws();
                        if self.eat(b'}') { break; }
                        self.token(b',')?;
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.ws();
                if !self.eat(b']') {
                    loop {
                        self.value(depth + 1)?;
                        self.ws();
                        if self.eat(b']') { break; }
                        self.token(b',')?;
                    }
                }
            }
            b't' | b'f' | b'n' => {
                let literal = match self.peek().unwrap() {
                    b't' => "true", b'f' => "false", _ => "null",
                };
                if !self.text[self.pos..].starts_with(literal) { return Err(()); }
                self.pos += literal.len();
            }
            b'-' | b'0'..=b'9' => self.number()?,
            _ => return Err(()),
        }
        Ok(None)
    }
    fn digits(&mut self) -> Result<(), ()> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9')) { self.pos += 1; }
        if self.pos == start { Err(()) } else { Ok(()) }
    }
    fn number(&mut self) -> Result<(), ()> {
        self.eat(b'-');
        if !self.eat(b'0') { self.digits()?; }
        if self.eat(b'.') { self.digits()?; }
        if self.eat(b'e') || self.eat(b'E') {
            if !self.eat(b'+') { self.eat(b'-'); }
            self.digits()?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_json_whitespace_escapes_and_extra_values() {
        let text = r#" {"output":"\u0030\u0030","extra":[true,null,-2.5e+3,{"x":"\ud83d\ude00"}],"input":"00","program":"ab"} "#;
        assert_eq!(fields(text).unwrap(), ["ab", "00", "00"]);
    }
    #[test]
    fn rejects_ambiguous_and_malformed_instances() {
        for text in [
            r#"invalid {"program":"ab","input":"00","output":"00"}"#,
            r#"{"program":"ab","input":"00","output":"00"} invalid"#,
            r#"{"program":"ab","input":"00","output":"00""#,
            r#"{"program":"ab","input":"00","output":"00","out\u0070ut":"ff"}"#,
            r#"{"program":"ab","input":"00","output":"00",}"#,
            r#"{"program":"ab","input":"00","output":"00","x":01}"#,
            r#"{"program":"ab","input":"00","output":"00","x":"\ud800"}"#,
            r#"{"program":"ab","input":"00","output":null}"#,
        ] { assert!(fields(text).is_err(), "accepted {text}"); }
    }
}
