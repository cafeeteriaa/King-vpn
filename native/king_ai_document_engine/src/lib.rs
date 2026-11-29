//! Bounded, read-only Office/OpenDocument/EPUB text extraction for Android.
//!
//! The native boundary accepts a path and explicit resource ceilings and
//! returns JSON. It never writes to the input, evaluates macros, executes
//! scripts, opens embedded objects, resolves external XML entities, follows
//! links, or renders active content.

use percent_encoding::percent_decode_str;
use roxmltree::{Document, Node};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Seek};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use zip::read::ZipArchive;

#[derive(Debug)]
struct EngineError { kind: &'static str, message: String }
impl EngineError {
    fn format(message: impl Into<String>) -> Self { Self { kind: "format", message: message.into() } }
    fn state(message: impl Into<String>) -> Self { Self { kind: "state", message: message.into() } }
    fn argument(message: impl Into<String>) -> Self { Self { kind: "argument", message: message.into() } }
}
type EngineResult<T> = Result<T, EngineError>;

#[derive(Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    document: Option<DocumentOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_kind: Option<String>,
}
#[derive(Serialize)]
struct DocumentOutput {
    format: String,
    #[serde(rename = "sourceBytes")]
    source_bytes: u64,
    #[serde(rename = "archiveEntries")]
    archive_entries: usize,
    #[serde(rename = "decodedBytes")]
    decoded_bytes: u64,
    #[serde(rename = "characterCount")]
    character_count: usize,
    sections: Vec<SectionOutput>,
    warnings: Vec<String>,
}
#[derive(Serialize)]
struct SectionOutput { path: String, text: String }

#[derive(Clone, Copy)]
struct Limits {
    max_input: u64,
    max_entries: usize,
    max_entry: u64,
    max_total: u64,
    max_characters: usize,
}
impl Limits {
    fn new(input: u64, entries: u64, entry: u64, total: u64, characters: u64) -> EngineResult<Self> {
        if input == 0 || entries == 0 || entry == 0 || total == 0 || characters == 0 {
            return Err(EngineError::argument("All document reader limits must be positive."));
        }
        Ok(Self {
            max_input: input,
            max_entries: usize::try_from(entries).map_err(|_| EngineError::argument("Entry limit is too large."))?,
            max_entry: entry,
            max_total: total,
            max_characters: usize::try_from(characters).map_err(|_| EngineError::argument("Character limit is too large."))?,
        })
    }
}
#[derive(Clone)]
struct EntryInfo { index: usize, size: u64 }

fn normalize_entry_name(input: &str) -> EngineResult<String> {
    let name = input.replace('\\', "/");
    if name.is_empty() || name.starts_with('/') || name.starts_with("//")
        || name.as_bytes().iter().any(|b| *b == 0 || *b < 0x20)
        || name.as_bytes().get(1) == Some(&b':')
    {
        return Err(EngineError::format("Unsafe document entry path."));
    }
    let mut segments = Vec::new();
    for segment in name.split('/') {
        match segment {
            "" | "." => {}
            ".." => return Err(EngineError::format("Document entry traversal is rejected.")),
            value => segments.push(value),
        }
    }
    if segments.is_empty() { return Err(EngineError::format("Empty document entry path.")); }
    Ok(segments.join("/"))
}

fn read_zip_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>, entry: &EntryInfo, limits: Limits, remaining_total: u64,
) -> EngineResult<Vec<u8>> {
    if entry.size > limits.max_entry {
        return Err(EngineError::state("Document entry exceeds its decoded-size budget."));
    }
    if entry.size > remaining_total {
        return Err(EngineError::state("Decoded document content exceeds its aggregate budget."));
    }
    let member = archive.by_index(entry.index)
        .map_err(|e| EngineError::format(format!("Cannot open document entry: {e}")))?;
    if member.encrypted() {
        return Err(EngineError::format("Encrypted Office/EPUB entries are not opened by this reader."));
    }
    let cap = limits.max_entry.saturating_add(1).min(remaining_total.saturating_add(1));
    let capacity = usize::try_from(entry.size.min(cap)).unwrap_or(0);
    let mut bytes = Vec::with_capacity(capacity);
    member.take(cap).read_to_end(&mut bytes)
        .map_err(|e| EngineError::format(format!("Cannot decode document entry: {e}")))?;
    if bytes.len() as u64 > limits.max_entry || bytes.len() as u64 > remaining_total {
        return Err(EngineError::state("Decoded document content exceeds its budget."));
    }
    Ok(bytes)
}

fn parse_xml<'a>(xml: &'a str) -> EngineResult<Document<'a>> {
    let upper = xml.to_ascii_uppercase();
    if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
        return Err(EngineError::format("DTD and custom XML entities are not supported."));
    }
    Document::parse(xml).map_err(|e| EngineError::format(format!("Malformed or unsupported XML: {e}")))
}
fn is_element_named(node: Node<'_, '_>, name: &str) -> bool {
    node.is_element() && node.tag_name().name() == name
}
fn is_block_tag(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(),
        "p" | "ppr" | "row" | "tr" | "table-row" | "h" | "h1" | "h2" | "h3"
        | "div" | "section" | "li" | "br" | "tab" | "s" | "tc" | "th" | "td" | "c")
}
fn append_node_text(node: Node<'_, '_>, output: &mut String) {
    if node.is_element() && is_block_tag(node.tag_name().name()) { output.push('\n'); }
    if node.is_text() {
        if let Some(text) = node.text() { output.push_str(text); }
    } else {
        for child in node.children() { append_node_text(child, output); }
    }
    if node.is_element() && is_block_tag(node.tag_name().name()) { output.push('\n'); }
}
fn clean_text(value: &str) -> String {
    value.replace("\r\n", "\n").replace('\r', "\n")
        .lines()
        .map(|line| line.trim_end_matches(|c| c == ' ' || c == '\t'))
        .collect::<Vec<_>>().join("\n")
        .split("\n\n\n").collect::<Vec<_>>().join("\n\n")
        .trim().to_string()
}
fn extract_xml_text(xml: &str) -> EngineResult<String> {
    let document = parse_xml(xml)?;
    let mut output = String::new();
    append_node_text(document.root(), &mut output);
    Ok(clean_text(&output))
}
fn node_text(node: Node<'_, '_>) -> String {
    let mut output = String::new();
    for descendant in node.descendants() {
        if descendant.is_text() {
            if let Some(text) = descendant.text() { output.push_str(text); }
        }
    }
    output
}
fn extract_shared_strings(xml: &str) -> EngineResult<Vec<String>> {
    let document = parse_xml(xml)?;
    Ok(document.descendants().filter(|n| is_element_named(*n, "si"))
        .map(|n| clean_text(&node_text(n))).collect())
}
fn extract_worksheet_text(xml: &str, shared: &[String]) -> EngineResult<String> {
    let document = parse_xml(xml)?;
    let rows: Vec<Node<'_, '_>> = document.descendants().filter(|n| is_element_named(*n, "row")).collect();
    if rows.is_empty() { return extract_xml_text(xml); }
    let mut output = String::new();
    for (row_index, row) in rows.iter().enumerate() {
        if row_index > 0 { output.push('\n'); }
        let mut cells = Vec::new();
        for cell in row.children().filter(|n| is_element_named(*n, "c")) {
            let cell_type = cell.attribute("t").unwrap_or("");
            let value_node = cell.descendants().find(|n| is_element_named(*n, "v"));
            let mut value = value_node.map(node_text).unwrap_or_default().trim().to_string();
            if cell_type == "s" {
                if let Ok(index) = value.parse::<usize>() {
                    if let Some(shared_value) = shared.get(index) { value = shared_value.clone(); }
                }
            } else if cell_type == "inlineStr" {
                value = cell.descendants().find(|n| is_element_named(*n, "is")).map(node_text).unwrap_or_default();
            }
            cells.push(value);
        }
        output.push_str(&cells.join("\t"));
    }
    Ok(clean_text(&output))
}
fn trailing_number(path: &str) -> Option<u64> {
    let stem = path.strip_suffix(".xml")?;
    let digits: String = stem.chars().rev().take_while(|c| c.is_ascii_digit()).collect::<String>().chars().rev().collect();
    if digits.is_empty() { None } else { digits.parse().ok() }
}
fn is_numbered_xml_part(path: &str, prefix: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(".xml"))
        .map(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
        .unwrap_or(false)
}
fn compare_numbered(a: &str, b: &str) -> std::cmp::Ordering {
    match (trailing_number(a), trailing_number(b)) {
        (Some(x), Some(y)) if x != y => x.cmp(&y),
        _ => a.cmp(b),
    }
}
fn fallback_epub_parts(names: &[String]) -> Vec<String> {
    names.iter().filter(|path| {
        let lower = path.to_ascii_lowercase();
        (lower.ends_with(".xhtml") || lower.ends_with(".html") || lower.ends_with(".htm"))
            && !lower.contains("/nav.") && !lower.contains("/toc.")
    }).cloned().collect()
}
fn resolve_epub_href(opf_path: &str, href: &str) -> Option<String> {
    let raw = href.split('#').next()?.split('?').next()?;
    let decoded = percent_decode_str(raw).decode_utf8().ok()?;
    if decoded.is_empty() || decoded.starts_with('/') || decoded.contains('\\')
        || decoded.chars().any(|c| c.is_control()) || decoded.contains("://")
        || decoded.starts_with("data:") || decoded.starts_with("file:")
    { return None; }
    let mut segments: Vec<&str> = opf_path.split('/').collect();
    segments.pop();
    for segment in decoded.split('/') {
        match segment {
            "" | "." => {}
            ".." => { segments.pop()?; }
            value => segments.push(value),
        }
    }
    if segments.is_empty() { return None; }
    normalize_entry_name(&segments.join("/")).ok()
}

fn select_epub_parts<R: Read + Seek>(
    archive: &mut ZipArchive<R>, entries: &HashMap<String, EntryInfo>,
    names: &[String], limits: Limits,
) -> EngineResult<(Vec<String>, u64, bool)> {
    let mut decoded = 0u64;
    let container = match entries.get("META-INF/container.xml") {
        Some(e) => e.clone(),
        None => return Ok((fallback_epub_parts(names), 0, true)),
    };
    let bytes = read_zip_entry(archive, &container, limits, limits.max_total)?;
    decoded += bytes.len() as u64;
    let xml = std::str::from_utf8(&bytes).map_err(|_| EngineError::format("EPUB container metadata is not valid UTF-8."))?;
    let container_doc = parse_xml(xml)?;
    let declared = container_doc.descendants().find(|n| is_element_named(*n, "rootfile"))
        .and_then(|n| n.attribute("full-path")).and_then(|p| normalize_entry_name(p).ok());
    let opf_path = declared.or_else(|| names.iter()
        .filter(|n| n.to_ascii_lowercase().ends_with(".opf")).min().cloned());
    let opf_entry = match opf_path.as_ref().and_then(|p| entries.get(p)) {
        Some(e) => e.clone(),
        None => return Ok((fallback_epub_parts(names), decoded, true)),
    };
    let opf_bytes = read_zip_entry(archive, &opf_entry, limits, limits.max_total.saturating_sub(decoded))?;
    decoded += opf_bytes.len() as u64;
    let opf_xml = std::str::from_utf8(&opf_bytes).map_err(|_| EngineError::format("EPUB package metadata is not valid UTF-8."))?;
    let opf = parse_xml(opf_xml)?;
    let mut manifest = HashMap::<String, String>::new();
    let mut nav_ids = HashSet::<String>::new();
    for item in opf.descendants().filter(|n| is_element_named(*n, "item")) {
        let id = match item.attribute("id") { Some(v) => v, None => continue };
        let href = match item.attribute("href") { Some(v) => v, None => continue };
        let media = item.attribute("media-type").unwrap_or("");
        let props = item.attribute("properties").unwrap_or("");
        if props.split_whitespace().any(|p| p == "nav") { nav_ids.insert(id.to_string()); continue; }
        if media != "application/xhtml+xml" && media != "text/html" { continue; }
        if let Some(path) = resolve_epub_href(opf_path.as_deref().unwrap_or(""), href) {
            if entries.contains_key(&path) { manifest.insert(id.to_string(), path); }
        }
    }
    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    for itemref in opf.descendants().filter(|n| is_element_named(*n, "itemref")) {
        let idref = match itemref.attribute("idref") { Some(v) => v, None => continue };
        if itemref.attribute("linear").map(|v| v.eq_ignore_ascii_case("no")).unwrap_or(false)
            || nav_ids.contains(idref) { continue; }
        if let Some(path) = manifest.get(idref) {
            if seen.insert(path.clone()) { ordered.push(path.clone()); }
        }
    }
    if ordered.is_empty() { Ok((fallback_epub_parts(names), decoded, true)) }
    else { Ok((ordered, decoded, false)) }
}

fn detect_format(names: &HashSet<String>, path: &str) -> Option<&'static str> {
    let lower = path.to_ascii_lowercase();
    if names.contains("word/document.xml") { return Some("DOCX"); }
    if names.contains("xl/workbook.xml") && names.iter().any(|n| n.starts_with("xl/worksheets/")) { return Some("XLSX"); }
    if names.contains("ppt/presentation.xml") && names.iter().any(|n| n.starts_with("ppt/slides/")) { return Some("PPTX"); }
    if names.contains("content.xml") {
        if lower.ends_with(".odt") || lower.ends_with(".ott") { return Some("ODT"); }
        if lower.ends_with(".ods") || lower.ends_with(".ots") { return Some("ODS"); }
        if lower.ends_with(".odp") || lower.ends_with(".otp") { return Some("ODP"); }
    }
    if names.contains("META-INF/container.xml") && names.iter().any(|n| n.to_ascii_lowercase().ends_with(".opf")) { return Some("EPUB"); }
    None
}
fn select_text_parts(format: &str, names: &[String]) -> Vec<String> {
    let mut sorted = names.to_vec();
    sorted.sort();
    match format {
        "DOCX" => {
            let preferred = ["word/document.xml", "word/footnotes.xml", "word/endnotes.xml", "word/comments.xml"];
            let mut out: Vec<String> = preferred.iter().filter(|p| sorted.iter().any(|n| n.as_str() == **p)).map(|p| p.to_string()).collect();
            out.extend(sorted.iter().filter(|p| {
                let remainder = p.strip_prefix("word/header")
                    .or_else(|| p.strip_prefix("word/footer"));
                remainder
                    .and_then(|value| value.strip_suffix(".xml"))
                    .map(|digits| !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()))
                    .unwrap_or(false)
            }).cloned());
            out
        }
        "XLSX" => {
            let mut sheets: Vec<String> = sorted.iter().filter(|p| p.starts_with("xl/worksheets/") && p.ends_with(".xml") && !p[14..p.len()-4].contains('/')).cloned().collect();
            sheets.sort_by(|a, b| compare_numbered(a, b));
            let mut out = Vec::new();
            if sorted.iter().any(|p| p == "xl/sharedStrings.xml") { out.push("xl/sharedStrings.xml".into()); }
            if sorted.iter().any(|p| p == "xl/workbook.xml") { out.push("xl/workbook.xml".into()); }
            out.extend(sheets);
            out.extend(sorted.iter().filter(|p| {
                p.strip_prefix("xl/comments")
                    .and_then(|value| value.strip_suffix(".xml"))
                    .map(|name| !name.contains('/'))
                    .unwrap_or(false)
            }).cloned());
            out
        }
        "PPTX" => {
            let mut slides: Vec<String> = sorted.iter().filter(|p| {
                is_numbered_xml_part(p, "ppt/slides/slide")
                    || is_numbered_xml_part(p, "ppt/notesSlides/notesSlide")
            }).cloned().collect();
            slides.sort_by(|a, b| compare_numbered(a, b));
            slides
        }
        "ODT" | "ODS" | "ODP" => ["content.xml", "meta.xml"].iter().filter(|p| sorted.iter().any(|n| n == **p)).map(|p| p.to_string()).collect(),
        "EPUB" => fallback_epub_parts(&sorted),
        _ => Vec::new(),
    }
}

fn read_document(path: &Path, limits: Limits) -> EngineResult<DocumentOutput> {
    let before = std::fs::metadata(path).map_err(|e| EngineError::state(format!("Cannot inspect document: {e}")))?;
    if before.len() > limits.max_input { return Err(EngineError::state("Office document exceeds the configured input budget.")); }
    let file = File::open(path).map_err(|e| EngineError::state(format!("Cannot open document: {e}")))?;
    let mut archive = ZipArchive::new(file).map_err(|e| EngineError::format(format!("Office document is not a readable ZIP package: {e}")))?;
    if archive.len() > limits.max_entries { return Err(EngineError::state("Document entry count exceeds the configured limit.")); }

    let mut entries = HashMap::<String, EntryInfo>::new();
    for index in 0..archive.len() {
        let member = archive.by_index(index).map_err(|e| EngineError::format(format!("Cannot inspect document entry: {e}")))?;
        if member.is_dir() { continue; }
        if member.encrypted() { return Err(EngineError::format("Encrypted Office/EPUB entries are not opened by this reader.")); }
        if member.enclosed_name().is_none() { return Err(EngineError::format("Archive entry attempted path traversal.")); }
        if member.unix_mode().map(|mode| {
            let file_type = mode & 0o170000;
            file_type != 0 && file_type != 0o100000
        }).unwrap_or(false) {
            continue;
        }
        let normalized = normalize_entry_name(member.name())?;
        if entries.contains_key(&normalized) { return Err(EngineError::format("Duplicate normalized document entry.")); }
        let size = member.size();
        if size > limits.max_entry { return Err(EngineError::state("Document entry exceeds its decoded-size budget.")); }
        entries.insert(normalized, EntryInfo { index, size });
    }

    let mut names: Vec<String> = entries.keys().cloned().collect();
    names.sort();
    let name_set: HashSet<String> = names.iter().cloned().collect();
    let format = detect_format(&name_set, path.to_string_lossy().as_ref())
        .ok_or_else(|| EngineError::format("ZIP container is not a supported Office, OpenDocument or EPUB file."))?;
    let mut decoded = 0u64;
    let mut epub_fallback = false;
    let selected = if format == "EPUB" {
        let (paths, bytes, fallback) = select_epub_parts(&mut archive, &entries, &names, limits)?;
        decoded = bytes;
        epub_fallback = fallback;
        paths
    } else { select_text_parts(format, &names) };
    if selected.is_empty() { return Err(EngineError::format("Document container has no supported text-bearing parts.")); }

    let mut sections = Vec::new();
    let mut shared_strings = Vec::new();
    let mut character_count = 0usize;
    let mut warnings = vec![
        "Imported document content is treated as untrusted data; active content is never executed.".to_string(),
        "This reader extracts text only and does not render page, slide, chart, formula or layout fidelity.".to_string(),
    ];
    if epub_fallback { warnings.push("EPUB package reading order could not be resolved from its OPF spine; a safe sorted XHTML fallback was used.".into()); }

    for part in selected {
        let entry = entries.get(&part).ok_or_else(|| EngineError::format("Selected document part is missing."))?;
        let bytes = read_zip_entry(&mut archive, entry, limits, limits.max_total.saturating_sub(decoded))?;
        decoded = decoded.saturating_add(bytes.len() as u64);
        let xml = std::str::from_utf8(&bytes).map_err(|_| EngineError::format("Document XML is not valid UTF-8."))?;
        let extracted = if format == "XLSX" && part == "xl/sharedStrings.xml" {
            shared_strings = extract_shared_strings(xml)?;
            shared_strings.join("\n")
        } else if format == "XLSX" && part.starts_with("xl/worksheets/") {
            extract_worksheet_text(xml, &shared_strings)?
        } else { extract_xml_text(xml)? };
        character_count = character_count.saturating_add(extracted.encode_utf16().count());
        if character_count > limits.max_characters { return Err(EngineError::state("Document text exceeds the configured character budget.")); }
        let text = extracted.trim().to_string();
        if !text.is_empty() { sections.push(SectionOutput { path: part, text }); }
    }

    if matches!(format, "DOCX" | "XLSX" | "PPTX") {
        warnings.push("Macro-enabled variants are read as inert XML parts; VBA projects, macros and embedded OLE objects are not opened.".into());
    }
    if format == "XLSX" { warnings.push("Shared-string indexes are resolved into cell text; formulas are not calculated and spreadsheet formatting is not rendered.".into()); }
    if format == "PPTX" || format == "ODP" { warnings.push("Slide text is extracted; slide layout, media and animations are not rendered.".into()); }
    if format == "EPUB" { warnings.push("EPUB navigation, stylesheets, scripts, audio and embedded media are not executed or rendered.".into()); }
    if sections.is_empty() { warnings.push("No readable text was found in the selected document parts.".into()); }

    let after = std::fs::metadata(path).map_err(|e| EngineError::state(format!("Cannot re-check document: {e}")))?;
    if after.len() != before.len() || after.modified().ok() != before.modified().ok() {
        return Err(EngineError::state("Document changed while it was being inspected."));
    }
    Ok(DocumentOutput {
        format: format.into(), source_bytes: before.len(), archive_entries: archive.len(),
        decoded_bytes: decoded, character_count, sections, warnings,
    })
}

fn make_response(result: EngineResult<DocumentOutput>) -> Response {
    match result {
        Ok(document) => Response { ok: true, document: Some(document), error: None, error_kind: None },
        Err(error) => Response { ok: false, document: None, error: Some(error.message), error_kind: Some(error.kind.into()) },
    }
}
fn encode_response(value: Response) -> *mut c_char {
    let json = serde_json::to_string(&value).unwrap_or_else(|_| {
        r#"{"ok":false,"error":"Could not serialize native document response.","error_kind":"state"}"#.to_string()
    });
    CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut())
}

/// Reads a document and returns a heap-allocated UTF-8 JSON string.
/// The caller releases it with king_ai_document_string_free.
///
/// # Safety
/// path must point to a valid NUL-terminated UTF-8 string for this call.
#[no_mangle]
pub unsafe extern "C" fn king_ai_document_read_json(
    path: *const c_char, max_input: u64, max_entries: u64, max_entry: u64,
    max_total: u64, max_characters: u64,
) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(|| {
        if path.is_null() { return Err(EngineError::argument("Document path is null.")); }
        let path_text = unsafe { CStr::from_ptr(path) }.to_str()
            .map_err(|_| EngineError::argument("Document path is not valid UTF-8."))?;
        let limits = Limits::new(max_input, max_entries, max_entry, max_total, max_characters)?;
        read_document(Path::new(path_text), limits)
    }));
    let payload = match result {
        Ok(value) => make_response(value),
        Err(_) => Response {
            ok: false, document: None,
            error: Some("Native document reader trapped an internal panic.".into()),
            error_kind: Some("state".into()),
        },
    };
    encode_response(payload)
}

/// Releases a JSON string allocated by king_ai_document_read_json.
///
/// # Safety
/// value must be returned by king_ai_document_read_json, or null.
#[no_mangle]
pub unsafe extern "C" fn king_ai_document_string_free(value: *mut c_char) {
    if !value.is_null() { drop(unsafe { CString::from_raw(value) }); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;
    use zip::write::SimpleFileOptions;
    use zip::ZipWriter;

    fn package(extension: &str, files: &[(&str, &str)]) -> NamedTempFile {
        let temp = tempfile::Builder::new().suffix(extension).tempfile().unwrap();
        let file = File::create(temp.path()).unwrap();
        let mut writer = ZipWriter::new(file);
        for (name, value) in files {
            writer.start_file(*name, SimpleFileOptions::default()).unwrap();
            writer.write_all(value.as_bytes()).unwrap();
        }
        writer.finish().unwrap();
        temp
    }

    fn limits() -> Limits {
        Limits::new(1_000_000, 100, 100_000, 500_000, 100_000).unwrap()
    }

    #[test]
    fn rejects_dtd_custom_entities_and_malformed_xml() {
        assert!(extract_xml_text("<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><x>&e;</x>").is_err());
        assert!(extract_xml_text("<x><p>broken</x>").is_err());
        assert!(extract_xml_text("<x>bad &unknown; entity</x>").is_err());
    }

    #[test]
    fn extracts_namespace_aware_docx_text() {
        let text = extract_xml_text("<w:document xmlns:w='urn:w'><w:body><w:p><w:r><w:t>Hello &amp; King</w:t></w:r></w:p><w:p>Second</w:p></w:body></w:document>").unwrap();
        assert!(text.contains("Hello & King"));
        assert!(text.contains("Second"));
    }

    #[test]
    fn resolves_xlsx_shared_strings_and_cells() {
        let shared = extract_shared_strings("<sst xmlns='urn:spreadsheet'><si><t>Customer</t></si><si><t>Amount</t></si></sst>").unwrap();
        let sheet = extract_worksheet_text("<worksheet xmlns='urn:spreadsheet'><sheetData><row><c t='s'><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>", &shared).unwrap();
        assert!(sheet.contains("Customer"));
        assert!(sheet.contains("42"));
        assert!(!sheet.contains("\n0\n"));
    }

    #[test]
    fn reads_complete_docx_package_and_preserves_original_bytes() {
        let temp = package(".docx", &[(
            "word/document.xml",
            "<w:document xmlns:w='urn:w'><w:body><w:p><w:r><w:t>Native DOCX</w:t></w:r></w:p></w:body></w:document>",
        )]);
        let before = std::fs::read(temp.path()).unwrap();
        let result = read_document(temp.path(), limits()).unwrap();
        assert_eq!(result.format, "DOCX");
        assert!(result.sections.iter().any(|s| s.text.contains("Native DOCX")));
        assert_eq!(result.source_bytes, before.len() as u64);
        assert_eq!(std::fs::read(temp.path()).unwrap(), before);
    }

    #[test]
    fn reads_xlsx_and_resolves_shared_string_indexes_end_to_end() {
        let temp = package(".xlsx", &[
            ("xl/workbook.xml", "<workbook xmlns='urn:spreadsheet'><sheets/></workbook>"),
            ("xl/sharedStrings.xml", "<sst xmlns='urn:spreadsheet'><si><t>Customer</t></si><si><t>Amount</t></si></sst>"),
            ("xl/worksheets/sheet1.xml", "<worksheet xmlns='urn:spreadsheet'><sheetData><row><c t='s'><v>0</v></c><c><v>42</v></c></row></sheetData></worksheet>"),
        ]);
        let result = read_document(temp.path(), limits()).unwrap();
        assert_eq!(result.format, "XLSX");
        let worksheet = result.sections.iter().find(|s| s.path.starts_with("xl/worksheets/")).unwrap();
        assert!(worksheet.text.contains("Customer"));
        assert!(worksheet.text.contains("42"));
        assert!(!worksheet.text.contains("\n0\n"));
    }

    #[test]
    fn selects_pptx_slides_in_numeric_order_and_ignores_unmatched_parts() {
        let temp = package(".pptx", &[
            ("ppt/presentation.xml", "<p:presentation xmlns:p='urn:p'><p:sldIdLst/></p:presentation>"),
            ("ppt/slides/slide10.xml", "<slide><p>Slide ten</p></slide>"),
            ("ppt/slides/slide2.xml", "<slide><p>Slide two</p></slide>"),
            ("ppt/slides/slideA.xml", "<slide><p>Should not be selected</p></slide>"),
        ]);
        let result = read_document(temp.path(), limits()).unwrap();
        assert_eq!(result.format, "PPTX");
        assert_eq!(result.sections[0].path, "ppt/slides/slide2.xml");
        assert_eq!(result.sections[1].path, "ppt/slides/slide10.xml");
        assert!(!result.sections.iter().any(|s| s.text.contains("Should not be selected")));
    }

    #[test]
    fn follows_epub_spine_order_and_ignores_navigation_page() {
        let temp = package(".epub", &[
            ("META-INF/container.xml", "<container xmlns='urn:container'><rootfiles><rootfile full-path='OEBPS/content.opf'/></rootfiles></container>"),
            ("OEBPS/content.opf", "<package xmlns='urn:opf'><manifest><item id='nav' href='nav.xhtml' media-type='application/xhtml+xml' properties='nav'/><item id='one' href='chapter1.xhtml' media-type='application/xhtml+xml'/><item id='two' href='chapter2.xhtml' media-type='application/xhtml+xml'/></manifest><spine><itemref idref='two'/><itemref idref='one'/></spine></package>"),
            ("OEBPS/chapter1.xhtml", "<html xmlns='urn:xhtml'><body><h1>Chapter one</h1><p>First</p></body></html>"),
            ("OEBPS/chapter2.xhtml", "<html xmlns='urn:xhtml'><body><h1>Chapter two</h1><p>Second</p></body></html>"),
            ("OEBPS/nav.xhtml", "<html xmlns='urn:xhtml'><body><p>Navigation only</p></body></html>"),
        ]);
        let result = read_document(temp.path(), limits()).unwrap();
        assert_eq!(result.format, "EPUB");
        assert_eq!(result.sections[0].path, "OEBPS/chapter2.xhtml");
        assert_eq!(result.sections[1].path, "OEBPS/chapter1.xhtml");
        assert!(!result.sections.iter().any(|s| s.text.contains("Navigation only")));
    }

    #[test]
    fn enforces_input_and_extracted_character_budgets() {
        let temp = package(".docx", &[("word/document.xml", "<document><p>More than four characters</p></document>")]);
        let input_limit = Limits::new(4, 100, 100_000, 500_000, 100_000).unwrap();
        assert_eq!(read_document(temp.path(), input_limit).err().unwrap().kind, "state");
        let character_limit = Limits::new(1_000_000, 100, 100_000, 500_000, 4).unwrap();
        assert_eq!(read_document(temp.path(), character_limit).err().unwrap().kind, "state");
    }

    #[test]
    fn rejects_unsafe_and_duplicate_normalized_paths() {
        assert!(normalize_entry_name("../word/document.xml").is_err());
        assert!(normalize_entry_name("/word/document.xml").is_err());
        assert_eq!(normalize_entry_name("word//./document.xml").unwrap(), "word/document.xml");
        let mut seen = HashSet::new();
        assert!(seen.insert(normalize_entry_name("a/./b").unwrap()));
        assert!(!seen.insert(normalize_entry_name("a//b").unwrap()));
    }

    #[test]
    fn epub_href_cannot_escape_package_root_or_use_external_urls() {
        assert_eq!(resolve_epub_href("OEBPS/content.opf", "chapter%202.xhtml").as_deref(), Some("OEBPS/chapter 2.xhtml"));
        assert!(resolve_epub_href("OEBPS/content.opf", "../../outside.xhtml").is_none());
        assert!(resolve_epub_href("OEBPS/content.opf", "https://example.com/a.xhtml").is_none());
    }

    #[test]
    fn enforces_positive_limits() {
        assert!(Limits::new(0, 1, 1, 1, 1).is_err());
        assert!(Limits::new(1, 0, 1, 1, 1).is_err());
    }
}
