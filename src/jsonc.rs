//! Edit individual object properties without serializing other settings.
use anyhow::{ensure, Context, Result};
use serde_json::{Map, Value};

pub fn object(raw: &str) -> Result<Map<String, Value>> {
    let clean = crate::gui::strip_jsonc(raw);
    if clean.trim().is_empty() {
        return Ok(Map::new());
    }
    serde_json::from_str(clean.trim()).context("expected a JSON object")
}

fn trivia(s: &str, mut i: usize) -> usize {
    let b = s.as_bytes();
    while i < b.len() {
        if b[i].is_ascii_whitespace() {
            i += 1;
        } else if b[i..].starts_with(b"//") {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i..].starts_with(b"/*") {
            i += 2;
            while i < b.len() && !b[i..].starts_with(b"*/") {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            break;
        }
    }
    i
}

fn string_end(b: &[u8], mut i: usize) -> Result<usize> {
    i += 1;
    while i < b.len() {
        match b[i] {
            b'"' => return Ok(i + 1),
            b'\\' => i += 2,
            _ => i += 1,
        }
    }
    anyhow::bail!("unclosed string")
}

struct Field {
    start: usize,
    value: usize,
    end: usize,
    comma: Option<usize>,
    prev: Option<usize>,
    has_next: bool,
}
fn find(s: &str, key: &str) -> Result<Option<Field>> {
    let b = s.as_bytes();
    let mut i = trivia(s, s.len() - s.trim_start_matches('\u{feff}').len());
    ensure!(b.get(i) == Some(&b'{'), "expected object");
    i = trivia(s, i + 1);
    let mut prev = None;
    let mut field = None;
    while b.get(i) == Some(&b'"') {
        let start = i;
        i = string_end(b, i)?;
        let name: String = serde_json::from_str(&s[start..i])?;
        i = trivia(s, i);
        ensure!(b.get(i) == Some(&b':'), "missing colon");
        i = trivia(s, i + 1);
        let value = i;
        let mut end = i;
        let mut depth = 0usize;
        while i < b.len() {
            i = trivia(s, i);
            match b.get(i) {
                Some(b',' | b'}') if depth == 0 => break,
                Some(b'"') => i = string_end(b, i)?,
                Some(b'{' | b'[') => {
                    depth += 1;
                    i += 1;
                }
                Some(b'}' | b']') => {
                    depth = depth.checked_sub(1).context("bad nesting")?;
                    i += 1;
                }
                Some(_) => i += 1,
                None => anyhow::bail!("unterminated object"),
            }
            end = i;
        }
        let comma = (b.get(i) == Some(&b',')).then_some(i);
        let has_next = comma.is_some_and(|ci| b.get(trivia(s, ci + 1)) == Some(&b'"'));
        if name == key {
            ensure!(field.is_none(), "duplicate JSON property {key}");
            field = Some(Field {
                start,
                value,
                end,
                comma,
                prev,
                has_next,
            });
        }
        if comma.is_none() {
            break;
        }
        prev = comma;
        i = trivia(s, i + 1);
    }
    Ok(field)
}

pub fn edit(raw: &str, key: &str, new: Option<&Value>) -> Result<String> {
    let mut map = object(raw)?;
    let mut out = raw.to_string();
    if crate::gui::strip_jsonc(raw).trim().is_empty() {
        out.push_str("\n{}\n");
    }
    match (find(&out, key)?, new) {
        (Some(f), Some(v)) => out.replace_range(f.value..f.end, &serde_json::to_string(v)?),
        (Some(f), None) => {
            if let Some(i) = f.comma {
                out.remove(i);
            }
            out.replace_range(f.start..f.end, "");
            if !f.has_next {
                if let Some(i) = f.prev {
                    out.remove(i);
                }
            }
        }
        (None, Some(v)) => {
            let pos = trivia(&out, out.len() - out.trim_start_matches('\u{feff}').len()) + 1;
            let comma = if map.is_empty() { "" } else { "," };
            let eol = if out.contains("\r\n") { "\r\n" } else { "\n" };
            out.insert_str(
                pos,
                &format!("{eol}  {}: {v}{comma}", serde_json::to_string(key)?),
            );
        }
        (None, None) => return Ok(raw.into()),
    }
    if let Some(v) = new {
        map.insert(key.into(), v.clone());
    } else {
        map.remove(key);
    }
    ensure!(object(&out)? == map, "could not safely edit {key}");
    Ok(out)
}

pub fn server(raw: &str, new: Option<&Value>) -> Result<String> {
    let mut map = object(raw)?;
    if !map.contains_key("mcpServers") {
        return edit(
            raw,
            "mcpServers",
            new.map(|v| serde_json::json!({"veil":v})).as_ref(),
        );
    }
    let servers = map
        .get_mut("mcpServers")
        .and_then(Value::as_object_mut)
        .context("mcpServers must be an object")?;
    let f = find(raw, "mcpServers")?.context("missing mcpServers field")?;
    let patch = edit(&raw[f.value..f.end], "veil", new)?;
    let mut out = raw.to_owned();
    out.replace_range(f.value..f.end, &patch);
    if let Some(v) = new {
        servers.insert("veil".into(), v.clone());
    } else {
        servers.remove("veil");
    }
    ensure!(object(&out)? == map, "cannot safely edit MCP settings");
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deleting_last_property_with_trailing_comma_produces_strict_json() {
        let raw = r#"{ "a": 1, "b": 2, }"#;
        let out = edit(raw, "b", None).unwrap();
        let strict: Value = serde_json::from_str(&out).expect("output must be valid strict JSON");
        assert_eq!(strict, serde_json::json!({ "a": 1 }));

        let only = r#"{ "b": 2, }"#;
        let out_only = edit(only, "b", None).unwrap();
        let strict_only: Value =
            serde_json::from_str(&out_only).expect("output must be valid strict JSON");
        assert_eq!(strict_only, serde_json::json!({}));

        let first = r#"{ "a": 1, "b": 2, }"#;
        let out_first = edit(first, "a", None).unwrap();
        assert_eq!(
            object(&out_first).unwrap(),
            object(r#"{ "b": 2 }"#).unwrap()
        );
    }
}
