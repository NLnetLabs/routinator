//! Building JSON on the fly.

use std::{io, fmt};


//------------ JsonBuilder<W> ---------------------------------------------------

/// A helper type for building a JSON-encoded string on the fly.
///
/// Note that the builder only supports strings without control characters.
pub struct JsonBuilder<'a, W> {
    target: &'a mut W,
    indent: usize,
    empty: bool,
}

impl<'a, W> JsonBuilder<'a, W> {
    pub fn new(target: &'a mut W) -> Self {
        JsonBuilder {
            target,
            indent: 0,
            empty: true,
        }
    }
}

impl JsonBuilder<'static, Vec<u8>> {
    pub fn build<F>(op: F) -> Vec<u8>
    where F: FnOnce(&mut JsonBuilder<Vec<u8>>) -> Result<(), io::Error> {
        let mut target = Vec::new();
        let mut builder = JsonBuilder::new(&mut target);
        builder.array_object(op).unwrap();
        target
    }
}

impl<'a, W: io::Write> JsonBuilder<'a, W> {
    pub fn member_object<F>(
        &mut self, key: impl fmt::Display, op: F
    ) -> Result<(), io::Error>
    where F: FnOnce(&mut JsonBuilder<W>) -> Result<(), io::Error> {
        self.append_key(key)?;
        self.push_str("{\n")?;
        op(&mut JsonBuilder {
            target: &mut self.target,
            indent: self.indent + 1,
            empty: true
        })?;
        self.push_str("\n")?;
        self.append_indent()?;
        self.push_str("}")?;
        Ok(())
    }

    pub fn member_array<F>(
        &mut self, key: impl fmt::Display, op: F
    ) -> Result<(), io::Error>
    where F: FnOnce(&mut JsonBuilder<W>) -> Result<(), io::Error> {
        self.append_key(key)?;
        self.push_str("[\n")?;
        op(&mut JsonBuilder {
            target: self.target,
            indent: self.indent + 1,
            empty: true
        })?;
        self.push_str("\n")?;
        self.append_indent()?;
        self.push_str("]")?;
        Ok(())
    }

    pub fn member_str(
        &mut self, key: impl fmt::Display, value: impl fmt::Display
    ) -> Result<(), io::Error> {
        self.append_key(key)?;
        self.push_str("\"")?;
        write!(self.target, "{}", json_str(value))?;
        self.push_str("\"")?;
        Ok(())
    }

    pub fn member_raw(
        &mut self, key: impl fmt::Display, value: impl fmt::Display
    ) -> Result<(), io::Error> {
        self.append_key(key)?;
        write!(self.target, "{}", json_str(value))
    }

    pub fn array_object<F>(&mut self, op: F) -> Result<(), io::Error>
    where F: FnOnce(&mut JsonBuilder<W>) -> Result<(), io::Error> {
        self.append_array_head()?;
        self.append_indent()?;
        self.push_str("{\n")?;
        op(&mut JsonBuilder {
            target: self.target,
            indent: self.indent + 1,
            empty: true
        })?;
        self.push_str("\n")?;
        self.append_indent()?;
        self.push_str("}")?;
        Ok(())
    }

    pub fn array_array<F>(&mut self, op: F) -> Result<(), io::Error>
    where F: FnOnce(&mut JsonBuilder<W>) -> Result<(), io::Error> {
        self.append_array_head()?;
        self.append_indent()?;
        self.push_str("[\n")?;
        op(&mut JsonBuilder {
            target: self.target,
            indent: self.indent + 1,
            empty: true
        })?;
        self.push_str("\n")?;
        self.append_indent()?;
        self.push_str("]")?;
        Ok(())
    }

    pub fn array_str(
        &mut self, value: impl fmt::Display
    ) -> Result<(), io::Error>{
        self.append_array_head()?;
        self.append_indent()?;
        self.push_str("\"")?;
        write!(self.target, "{}", json_str(value))?;
        self.push_str("\"")?;
        Ok(())
    }

    pub fn array_raw(
        &mut self, value: impl fmt::Display
    ) -> Result<(), io::Error> {
        self.append_array_head()?;
        self.append_indent()?;
        write!(self.target, "{}", json_str(value))
    }

    fn push_str(&mut self, s: &str) -> Result<(), io::Error> {
        self.target.write_all(s.as_ref())
    }

    fn append_key(
        &mut self, key: impl fmt::Display
    ) -> Result<(), io::Error> {
        if self.empty {
            self.empty = false
        }
        else {
            self.push_str(",\n")?;
        }
        self.append_indent()?;
        self.push_str("\"")?;
        write!(self.target, "{}", json_str(key))?;
        self.push_str("\"")?;
        self.push_str(": ")?;
        Ok(())
    }

    fn append_array_head(&mut self) -> Result<(), io::Error> {
        if self.empty {
            self.empty = false
        }
        else {
            self.push_str(",\n")?;
        }
        Ok(())
    }

    fn append_indent(&mut self) -> Result<(), io::Error> {
        for _ in 0..self.indent {
            self.push_str("   ")?;
        }
        Ok(())
    }
}


//------------ json_str -----------------------------------------------------

pub fn json_str(val: impl fmt::Display) -> impl fmt::Display {
    struct WriteJsonStr<'a, 'f>(&'a mut fmt::Formatter<'f>);

    impl fmt::Write for WriteJsonStr<'_, '_> {
        fn write_str(&mut self, mut s: &str) -> fmt::Result {
            while let Some(idx) = s.find(['"', '\\']) {
                self.0.write_str(&s[..idx])?;
                self.0.write_str("\\")?;
                write!(self.0, "{}", char::from(s.as_bytes()[idx]))?;
                s = &s[idx + 1..];
            }
            self.0.write_str(s)
        }
    }

    struct JsonStr<T>(T);

    impl<T: fmt::Display> fmt::Display for JsonStr<T> {
        fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
            use std::fmt::Write;

            write!(&mut WriteJsonStr(f), "{}", self.0)
        }
    }

    JsonStr(val)
}


//============ Tests =========================================================

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_json_str() {
        assert_eq!(
            format!("{}", json_str("foo")).as_str(),
            "foo"
        );
        assert_eq!(
            format!("{}", json_str("f\"oo")).as_str(),
            "f\\\"oo"
        );
        assert_eq!(
            format!("{}", json_str("f\\oo")).as_str(),
            "f\\\\oo"
        );
        assert_eq!(
            format!("{}", json_str("\\oo")).as_str(),
            "\\\\oo"
        );
        assert_eq!(
            format!("{}", json_str("foo\\")).as_str(),
            "foo\\\\"
        );
    }
}

