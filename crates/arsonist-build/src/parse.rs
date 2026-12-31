//! Styx parser for image recipes ([spec:ars:syn:build.recipe.syntax],
//! [spec:ars:req:build.recipe.validate]).
//!
//! Collects every structural, tag, field, and format fault in a file with its
//! file, line, and column.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;
use styx_parse::{EventKind, ParseErrorKind};
use styx_tree::{BuildError, Entry, Object, Payload, Span, TreeBuilder, Value};

use super::args::{is_valid_arg_name, is_valid_github_repo};
use super::model::{
    ArgDefault, BuildPlatform, Command, Compression, Diagnostic, FetchPart, FetchSource,
    FileSource, FilesPart, GitSource, GithubSource, Healthcheck, Image, ImageBase,
    ImageHealthcheck, Network, On, Part, PartKind, PerPlatform, RunPart, RunsOn, Secret,
    SourceFiles, SourceLoc, Spanned, StepCommon, SystemPart,
};
use super::schema;
use arsonist_oci::registry::Reference;

/// One parsed recipe or included file before includes are merged.
#[derive(Debug)]
pub(crate) struct ParsedFile {
    pub root: Option<Spanned<String>>,
    pub include: Vec<Spanned<String>>,
    pub store: Option<Spanned<String>>,
    pub args: IndexMap<String, Spanned<ArgDefault>>,
    pub parts: IndexMap<String, Spanned<Part>>,
    pub images: IndexMap<String, Spanned<Image>>,
    pub images_loc: Option<SourceLoc>,
}

/// Parse one Styx recipe file into a [`ParsedFile`], appending every fault it
/// finds to `diagnostics`.
// [spec:ars:syn:build.recipe.syntax]
// [spec:ars:req:build.recipe.validate]
pub(crate) fn parse_file(
    file: &Path,
    part_root: &Path,
    source: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> ParsedFile {
    let mut out = ParsedFile {
        root: None,
        include: Vec::new(),
        store: None,
        args: IndexMap::new(),
        parts: IndexMap::new(),
        images: IndexMap::new(),
        images_loc: None,
    };

    let root_obj = match parse_root_object(file, source, diagnostics) {
        Some(obj) => obj,
        None => return out,
    };

    let mut ctx = ParserCtx {
        file,
        source,
        part_root: part_root.to_path_buf(),
        diagnostics,
    };

    // Resolve `root` first so parts declared in this file record its root
    // directory regardless of field order in the file.
    if let Some(root_entry) = root_obj
        .entries
        .iter()
        .find(|e| untagged_scalar(&e.key) == Some("root"))
        && let Some(raw_root) = untagged_scalar(&root_entry.value)
    {
        let base_dir = file.parent().unwrap_or_else(|| Path::new("."));
        ctx.part_root = normalize_path(&base_dir.join(raw_root));
    }

    let mut seen = HashSet::new();
    for entry in &root_obj.entries {
        let Some((key, key_loc)) = ctx.expect_key(entry, &mut seen, "recipe") else {
            continue;
        };
        match key {
            "root" => {
                if let Some(s) = ctx.expect_string(&entry.value, "`root`") {
                    out.root = Some(Spanned::new(s, value_loc(file, source, &entry.value)));
                }
            }
            "include" => {
                out.include = ctx.expect_string_seq(&entry.value, "`include`");
            }
            "args" => {
                ctx.parse_args_map(&entry.value, &mut out.args);
            }
            "store" => {
                if let Some(s) = ctx.expect_string(&entry.value, "`store`") {
                    let loc = value_loc(file, source, &entry.value);
                    if let Err(e) = Reference::parse(&s) {
                        ctx.error(loc.clone(), format!("invalid `store` reference {s:?}: {e}"));
                    }
                    out.store = Some(Spanned::new(s, loc));
                }
            }
            "parts" => {
                ctx.parse_parts_map(&entry.value, &mut out.parts);
            }
            "images" => {
                out.images_loc = Some(key_loc);
                ctx.parse_images_map(&entry.value, &mut out.images);
            }
            other => {
                ctx.error(
                    key_loc,
                    format!(
                        "unknown top-level field `{other}` (expected one of: {})",
                        schema::ROOT_FIELDS.join(", ")
                    ),
                );
            }
        }
    }

    out
}

/// Drive `styx_parse::Parser` into `TreeBuilder` so duplicate keys in an object
/// do not abort tree building and every fault in the file is reported in one
/// pass.
fn parse_root_object(
    file: &Path,
    source: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<Object> {
    let mut parser = styx_parse::Parser::new(source);
    let mut builder = TreeBuilder::new();
    let mut syntax_failed = false;
    while let Some(event) = parser.next_event() {
        match &event.kind {
            EventKind::Error {
                kind: ParseErrorKind::DuplicateKey { .. },
            } => {
                // Keep building the tree so `expect_key` reports the duplicate
                // key alongside every other fault in the file.
                continue;
            }
            EventKind::Error { kind } => {
                syntax_failed = true;
                diagnostics.push(Diagnostic::new(
                    offset_to_loc(file, source, Some(event.span)),
                    format!("Styx syntax error: {kind}"),
                ));
                continue;
            }
            _ => {}
        }
        builder.event(event);
    }
    if syntax_failed {
        return None;
    }
    match builder.finish() {
        Ok(Value {
            payload: Some(Payload::Object(root)),
            ..
        }) => Some(root),
        Ok(_) => {
            diagnostics.push(Diagnostic::new(
                SourceLoc::new(file.to_path_buf(), 1, 1),
                "recipe root must be an object",
            ));
            None
        }
        Err(BuildError::EmptyDocument) => Some(Object {
            entries: Vec::new(),
            span: None,
        }),
        Err(BuildError::Parse(kind, span)) => {
            diagnostics.push(Diagnostic::new(
                offset_to_loc(file, source, Some(span)),
                format!("Styx syntax error: {kind}"),
            ));
            None
        }
        Err(other) => {
            diagnostics.push(Diagnostic::new(
                SourceLoc::new(file.to_path_buf(), 1, 1),
                format!("Styx syntax error: {other}"),
            ));
            None
        }
    }
}

pub(crate) fn normalize_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(parts.last(), Some(Component::Normal(_))) {
                    parts.pop();
                } else if !matches!(parts.last(), Some(Component::RootDir)) {
                    parts.push(comp);
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        PathBuf::from(".")
    } else {
        parts.iter().collect()
    }
}

struct ParserCtx<'a> {
    file: &'a Path,
    source: &'a str,
    part_root: PathBuf,
    diagnostics: &'a mut Vec<Diagnostic>,
}

impl<'a> ParserCtx<'a> {
    fn val_loc(&self, v: &Value) -> SourceLoc {
        value_loc(self.file, self.source, v)
    }

    fn error(&mut self, loc: SourceLoc, msg: impl Into<String>) {
        self.diagnostics.push(Diagnostic::new(loc, msg));
    }

    fn expect_key<'b>(
        &mut self,
        entry: &'b Entry,
        seen: &mut HashSet<String>,
        context: &str,
    ) -> Option<(&'b str, SourceLoc)> {
        let loc = self.val_loc(&entry.key);
        let Some(name) = untagged_scalar(&entry.key) else {
            self.error(loc, format!("{context} keys must be plain strings"));
            return None;
        };
        if !seen.insert(name.to_owned()) {
            self.error(loc, format!("duplicate key `{name}` in {context}"));
            return None;
        }
        Some((name, loc))
    }

    fn expect_string(&mut self, v: &Value, what: &str) -> Option<String> {
        if let Some(tag) = &v.tag {
            self.error(
                self.val_loc(v),
                format!("{what} expects a plain string, not `@{}`", tag.name),
            );
            return None;
        }
        match &v.payload {
            Some(Payload::Scalar(s)) => Some(s.text.clone()),
            _ => {
                self.error(self.val_loc(v), format!("{what} must be a string"));
                None
            }
        }
    }

    fn expect_bool(&mut self, v: &Value, what: &str) -> Option<bool> {
        let s = self.expect_string(v, what)?;
        match s.as_str() {
            "true" => Some(true),
            "false" => Some(false),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be `true` or `false`, got {s:?}"),
                );
                None
            }
        }
    }

    fn expect_u32_range(&mut self, v: &Value, what: &str, min: u32, max: u32) -> Option<u32> {
        let s = self.expect_string(v, what)?;
        match s.parse::<i64>() {
            Ok(n) if n >= min as i64 && n <= max as i64 => Some(n as u32),
            Ok(n) => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be between {min} and {max}, got {n}"),
                );
                None
            }
            Err(_) => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be an integer, got {s:?}"),
                );
                None
            }
        }
    }

    fn expect_u64_min(&mut self, v: &Value, what: &str, min: u64) -> Option<u64> {
        let s = self.expect_string(v, what)?;
        match s.parse::<i64>() {
            Ok(n) if n >= min as i64 => Some(n as u64),
            Ok(n) => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be at least {min}, got {n}"),
                );
                None
            }
            Err(_) => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be an integer, got {s:?}"),
                );
                None
            }
        }
    }

    fn expect_object<'b>(&mut self, v: &'b Value, what: &str) -> Option<&'b Object> {
        if let Some(tag) = &v.tag {
            self.error(
                self.val_loc(v),
                format!("{what} expects an object `{{...}}`, not `@{}`", tag.name),
            );
            return None;
        }
        match &v.payload {
            Some(Payload::Object(obj)) => Some(obj),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be an object `{{...}}`"),
                );
                None
            }
        }
    }

    fn expect_tagged_object<'b>(&mut self, v: &'b Value, tag_name: &str) -> Option<&'b Object> {
        match &v.payload {
            Some(Payload::Object(obj)) => Some(obj),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("`@{tag_name}` must have an object payload `@{tag_name}{{...}}`"),
                );
                None
            }
        }
    }

    fn expect_tagged_string(&mut self, v: &Value, tag_name: &str) -> Option<String> {
        match &v.payload {
            Some(Payload::Scalar(s)) => Some(s.text.clone()),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("`@{tag_name}` must have a string payload"),
                );
                None
            }
        }
    }

    fn expect_tagged_seq<'b>(&mut self, v: &'b Value, tag_name: &str) -> Option<&'b [Value]> {
        match &v.payload {
            Some(Payload::Sequence(seq)) => Some(&seq.items),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("`@{tag_name}` must have a sequence payload `@{tag_name}(...)`"),
                );
                None
            }
        }
    }

    fn expect_unit_tag(&mut self, v: &Value, tag_name: &str) {
        if v.payload.is_some() {
            self.error(self.val_loc(v), format!("`@{tag_name}` takes no payload"));
        }
    }

    fn expect_string_seq(&mut self, v: &Value, what: &str) -> Vec<Spanned<String>> {
        if let Some(tag) = &v.tag {
            self.error(
                self.val_loc(v),
                format!("{what} expects a sequence `(...)`, not `@{}`", tag.name),
            );
            return Vec::new();
        }
        let Some(Payload::Sequence(seq)) = &v.payload else {
            self.error(
                self.val_loc(v),
                format!("{what} must be a sequence `(...)`"),
            );
            return Vec::new();
        };
        let mut out = Vec::with_capacity(seq.items.len());
        for item in &seq.items {
            if let Some(s) = self.expect_string(item, what) {
                out.push(Spanned::new(s, self.val_loc(item)));
            }
        }
        out
    }

    fn expect_string_or_seq(&mut self, v: &Value, what: &str) -> Vec<Spanned<String>> {
        if let Some(tag) = &v.tag {
            self.error(
                self.val_loc(v),
                format!("{what} expects a string or sequence, not `@{}`", tag.name),
            );
            return Vec::new();
        }
        match &v.payload {
            Some(Payload::Scalar(s)) => vec![Spanned::new(s.text.clone(), self.val_loc(v))],
            Some(Payload::Sequence(_)) => self.expect_string_seq(v, what),
            _ => {
                self.error(
                    self.val_loc(v),
                    format!("{what} must be a string or sequence of strings"),
                );
                Vec::new()
            }
        }
    }

    fn expect_string_map(
        &mut self,
        v: &Value,
        what: &str,
    ) -> Vec<(Spanned<String>, Spanned<String>)> {
        let Some(obj) = self.expect_object(v, what) else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(obj.entries.len());
        for entry in &obj.entries {
            let Some((k, kloc)) = self.expect_key(entry, &mut seen, what) else {
                continue;
            };
            if let Some(val) = self.expect_string(&entry.value, what) {
                out.push((
                    Spanned::new(k.to_owned(), kloc),
                    Spanned::new(val, self.val_loc(&entry.value)),
                ));
            }
        }
        out
    }

    fn expect_absolute_path(&mut self, v: &Value, what: &str) -> Option<Spanned<String>> {
        let s = self.expect_string(v, what)?;
        let loc = self.val_loc(v);
        if !is_valid_absolute_path(&s) {
            self.error(
                loc.clone(),
                format!("{what} path {s:?} must be an absolute path starting with `/`"),
            );
            return None;
        }
        Some(Spanned::new(s, loc))
    }

    fn expect_absolute_path_seq(&mut self, v: &Value, what: &str) -> Vec<Spanned<String>> {
        let items = self.expect_string_seq(v, what);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if !is_valid_absolute_path(&item.value) {
                self.error(
                    item.loc.clone(),
                    format!(
                        "{what} path {:?} must be an absolute path starting with `/`",
                        item.value
                    ),
                );
            } else {
                out.push(item);
            }
        }
        out
    }

    fn expect_arg_names(&mut self, v: &Value, what: &str) -> Vec<Spanned<String>> {
        let items = self.expect_string_seq(v, what);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if !is_valid_arg_name(&item.value) {
                self.error(
                    item.loc.clone(),
                    format!("invalid arg name {:?} in {what}", item.value),
                );
            } else {
                out.push(item);
            }
        }
        out
    }

    fn expect_part_names(&mut self, v: &Value, what: &str) -> Vec<Spanned<String>> {
        let items = self.expect_string_seq(v, what);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            if !is_valid_name(&item.value) {
                self.error(
                    item.loc.clone(),
                    format!("invalid part name {:?} in {what}", item.value),
                );
            } else {
                out.push(item);
            }
        }
        out
    }

    fn expect_platforms(&mut self, v: &Value, what: &str) -> Vec<Spanned<BuildPlatform>> {
        let items = self.expect_string_seq(v, what);
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            match item.value.parse::<BuildPlatform>() {
                Ok(p) => out.push(Spanned::new(p, item.loc)),
                Err(msg) => self.error(item.loc, msg),
            }
        }
        out
    }

    fn expect_mode(&mut self, v: &Value) -> Option<Spanned<String>> {
        let s = self.expect_string(v, "`mode`")?;
        let loc = self.val_loc(v);
        if !is_valid_mode(&s) {
            self.error(
                loc,
                format!("invalid file mode {s:?}; expected 3 or 4 octal digits such as 0755"),
            );
            return None;
        }
        Some(Spanned::new(s, loc))
    }

    fn expect_owner(&mut self, v: &Value) -> Option<Spanned<String>> {
        let s = self.expect_string(v, "`owner`")?;
        let loc = self.val_loc(v);
        if !is_valid_owner(&s) {
            self.error(
                loc,
                format!("invalid owner {s:?}; expected numeric `uid` or `uid:gid`"),
            );
            return None;
        }
        Some(Spanned::new(s, loc))
    }

    fn expect_size(&mut self, v: &Value, what: &str) -> Option<Spanned<String>> {
        let s = self.expect_string(v, what)?;
        let loc = self.val_loc(v);
        if !is_valid_size(&s) {
            self.error(
                loc,
                format!("invalid {what} size {s:?}; expected digits with optional K, M, G or T"),
            );
            return None;
        }
        Some(Spanned::new(s, loc))
    }

    fn expect_duration(&mut self, v: &Value, what: &str) -> Option<Spanned<String>> {
        let s = self.expect_string(v, what)?;
        let loc = self.val_loc(v);
        if !is_valid_duration(&s) {
            self.error(
                loc,
                format!("invalid {what} duration {s:?}; expected values such as 30s or 1m30s"),
            );
            return None;
        }
        Some(Spanned::new(s, loc))
    }

    fn expect_sha256(&mut self, v: &Value) -> Option<String> {
        let s = self.expect_string(v, "`sha256`")?;
        if !is_valid_sha256(&s) {
            self.error(
                self.val_loc(v),
                format!("invalid sha256 {s:?}; expected 64 lowercase hex digits"),
            );
            return None;
        }
        Some(s)
    }

    fn check_static_reference(&mut self, raw: &str, loc: &SourceLoc, what: &str) {
        if !raw.contains('{')
            && let Err(e) = Reference::parse(raw)
        {
            self.error(
                loc.clone(),
                format!("invalid {what} reference {raw:?}: {e}"),
            );
        }
    }

    fn parse_args_map(&mut self, v: &Value, out: &mut IndexMap<String, Spanned<ArgDefault>>) {
        let Some(obj) = self.expect_object(v, "`args`") else {
            return;
        };
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((name, loc)) = self.expect_key(entry, &mut seen, "`args`") else {
                continue;
            };
            if !is_valid_arg_name(name) {
                self.error(loc, format!("invalid arg name `{name}`"));
                continue;
            }
            let default = match &entry.value.tag {
                None => match &entry.value.payload {
                    Some(Payload::Scalar(s)) => ArgDefault::Default(s.text.clone()),
                    _ => {
                        self.error(
                            self.val_loc(&entry.value),
                            format!("arg `{name}` must be a string default or `@required`"),
                        );
                        continue;
                    }
                },
                Some(tag) if tag.name == "required" => {
                    self.expect_unit_tag(&entry.value, "required");
                    ArgDefault::Required
                }
                Some(tag) => {
                    self.error(
                        self.val_loc(&entry.value),
                        format!(
                            "unknown tag `@{}` for arg `{name}`; expected a string or `@required`",
                            tag.name
                        ),
                    );
                    continue;
                }
            };
            out.insert(name.to_owned(), Spanned::new(default, loc));
        }
    }

    fn parse_parts_map(&mut self, v: &Value, out: &mut IndexMap<String, Spanned<Part>>) {
        let Some(obj) = self.expect_object(v, "`parts`") else {
            return;
        };
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((name, loc)) = self.expect_key(entry, &mut seen, "`parts`") else {
                continue;
            };
            if !is_valid_name(name) {
                self.error(
                    loc.clone(),
                    format!("invalid part name `{name}`; must match `[a-z0-9][a-z0-9._-]*`"),
                );
            }
            if let Some(part) = self.parse_part(name, &entry.value) {
                out.insert(name.to_owned(), Spanned::new(part, loc));
            }
        }
    }

    fn parse_part(&mut self, name: &str, v: &Value) -> Option<Part> {
        let loc = self.val_loc(v);
        let Some(tag) = &v.tag else {
            self.error(
                loc,
                format!(
                    "part `{name}` must be tagged with one of: {}",
                    schema::PART_TAGS
                        .iter()
                        .map(|t| format!("`@{t}`"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
            );
            return None;
        };
        match tag.name.as_str() {
            "files" => self.parse_files_part(name, v),
            "fetch" => self.parse_fetch_part(name, v),
            "run" => self.parse_run_part(name, v),
            "system" => self.parse_system_part(name, v),
            other => {
                self.error(
                    loc,
                    format!(
                        "unknown part tag `@{other}` on `{name}` (expected `@files`, `@fetch`, `@run`, or `@system`)"
                    ),
                );
                None
            }
        }
    }

    fn parse_files_part(&mut self, name: &str, v: &Value) -> Option<Part> {
        let obj = self.expect_tagged_object(v, "files")?;
        let mut files = None;
        let mut args = Vec::new();
        let mut replaces = Vec::new();
        let mut platforms = None;
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, &format!("part `{name}`"))
            else {
                continue;
            };
            match key {
                "files" => files = Some(self.parse_files_map(&entry.value)),
                "args" => args = self.expect_arg_names(&entry.value, "`args`"),
                "replaces" => replaces = self.expect_absolute_path_seq(&entry.value, "`replaces`"),
                "platforms" => platforms = Some(self.expect_platforms(&entry.value, "`platforms`")),
                other => self.error(
                    kloc,
                    format!("unknown field `{other}` in `@files` part `{name}`"),
                ),
            }
        }
        let files = match files {
            Some(f) => f,
            None => {
                self.error(
                    self.val_loc(v),
                    format!("`@files` part `{name}` is missing required field `files`"),
                );
                Vec::new()
            }
        };
        Some(Part {
            root: self.part_root.clone(),
            args,
            platforms,
            kind: PartKind::Files(FilesPart { files, replaces }),
        })
    }

    fn parse_fetch_part(&mut self, name: &str, v: &Value) -> Option<Part> {
        let obj = self.expect_tagged_object(v, "fetch")?;
        let mut from = None;
        let mut files = None;
        let mut unpack = true;
        let mut strip = 0;
        let mut sha256 = None;
        let mut token = None;
        let mut args = Vec::new();
        let mut replaces = Vec::new();
        let mut platforms = None;
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, &format!("part `{name}`"))
            else {
                continue;
            };
            match key {
                "from" => from = self.parse_fetch_source(&entry.value),
                "files" => files = Some(self.parse_files_map(&entry.value)),
                "unpack" => {
                    if let Some(b) = self.expect_bool(&entry.value, "`unpack`") {
                        unpack = b;
                    }
                }
                "strip" => {
                    if let Some(n) = self.expect_u32_range(&entry.value, "`strip`", 0, 32) {
                        strip = n;
                    }
                }
                "sha256" => sha256 = self.parse_per_platform_sha256(&entry.value),
                "token" => {
                    if let Some(s) = self.expect_string(&entry.value, "`token`") {
                        let tloc = self.val_loc(&entry.value);
                        if !is_valid_secret_name(&s) {
                            self.error(tloc, format!("invalid secret name {s:?} in `token`"));
                        } else {
                            token = Some(Spanned::new(s, tloc));
                        }
                    }
                }
                "args" => args = self.expect_arg_names(&entry.value, "`args`"),
                "replaces" => replaces = self.expect_absolute_path_seq(&entry.value, "`replaces`"),
                "platforms" => platforms = Some(self.expect_platforms(&entry.value, "`platforms`")),
                other => self.error(
                    kloc,
                    format!("unknown field `{other}` in `@fetch` part `{name}`"),
                ),
            }
        }
        let loc = self.val_loc(v);
        let from = match from {
            Some(f) => f,
            None => {
                if !seen.contains("from") {
                    self.error(
                        loc.clone(),
                        format!("`@fetch` part `{name}` is missing required field `from`"),
                    );
                }
                Spanned::new(FetchSource::Url(String::new()), loc.clone())
            }
        };
        let files = match files {
            Some(f) => f,
            None => {
                self.error(
                    loc,
                    format!("`@fetch` part `{name}` is missing required field `files`"),
                );
                Vec::new()
            }
        };
        Some(Part {
            root: self.part_root.clone(),
            args,
            platforms,
            kind: PartKind::Fetch(FetchPart {
                from,
                files,
                unpack,
                strip,
                sha256,
                token,
                replaces,
            }),
        })
    }

    fn parse_fetch_source(&mut self, v: &Value) -> Option<Spanned<FetchSource>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => match &v.payload {
                Some(Payload::Scalar(s)) => {
                    Some(Spanned::new(FetchSource::Url(s.text.clone()), loc))
                }
                _ => {
                    self.error(
                        loc,
                        "`from` must be a URL string, `@github{...}`, `@git{...}`, `@image\"...\"`, or `@per-platform{...}`",
                    );
                    None
                }
            },
            Some(tag) => match tag.name.as_str() {
                "github" => {
                    let obj = self.expect_tagged_object(v, "github")?;
                    let mut repo = None;
                    let mut release = None;
                    let mut asset = None;
                    let mut seen = HashSet::new();
                    for entry in &obj.entries {
                        let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@github`")
                        else {
                            continue;
                        };
                        match key {
                            "repo" => {
                                if let Some(s) = self.expect_string(&entry.value, "`repo`") {
                                    let rloc = self.val_loc(&entry.value);
                                    if !s.contains('{') && !is_valid_github_repo(&s) {
                                        self.error(
                                            rloc.clone(),
                                            format!(
                                                "invalid GitHub repo {s:?}; expected `owner/name`"
                                            ),
                                        );
                                    }
                                    repo = Some(Spanned::new(s, rloc));
                                }
                            }
                            "release" => {
                                if let Some(s) = self.expect_string(&entry.value, "`release`") {
                                    release = Some(Spanned::new(s, self.val_loc(&entry.value)));
                                }
                            }
                            "asset" => {
                                asset = self.parse_per_platform_string(&entry.value, "`asset`")
                            }
                            other => {
                                self.error(kloc, format!("unknown field `{other}` in `@github`"))
                            }
                        }
                    }
                    let repo = repo.unwrap_or_else(|| {
                        if !seen.contains("repo") {
                            self.error(loc.clone(), "`@github` is missing required field `repo`");
                        }
                        Spanned::new(String::new(), loc.clone())
                    });
                    let release = release.unwrap_or_else(|| {
                        if !seen.contains("release") {
                            self.error(
                                loc.clone(),
                                "`@github` is missing required field `release`",
                            );
                        }
                        Spanned::new(String::new(), loc.clone())
                    });
                    let asset = asset.unwrap_or_else(|| {
                        if !seen.contains("asset") {
                            self.error(loc.clone(), "`@github` is missing required field `asset`");
                        }
                        Spanned::new(PerPlatform::Single(String::new()), loc.clone())
                    });
                    Some(Spanned::new(
                        FetchSource::Github(GithubSource {
                            repo,
                            release,
                            asset,
                        }),
                        loc,
                    ))
                }
                "git" => {
                    let obj = self.expect_tagged_object(v, "git")?;
                    let mut url = None;
                    let mut git_ref = None;
                    let mut submodules = false;
                    let mut seen = HashSet::new();
                    for entry in &obj.entries {
                        let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@git`") else {
                            continue;
                        };
                        match key {
                            "url" => {
                                if let Some(s) = self.expect_string(&entry.value, "`url`") {
                                    url = Some(Spanned::new(s, self.val_loc(&entry.value)));
                                }
                            }
                            "ref" => {
                                if let Some(s) = self.expect_string(&entry.value, "`ref`") {
                                    git_ref = Some(Spanned::new(s, self.val_loc(&entry.value)));
                                }
                            }
                            "submodules" => {
                                if let Some(b) = self.expect_bool(&entry.value, "`submodules`") {
                                    submodules = b;
                                }
                            }
                            other => self.error(kloc, format!("unknown field `{other}` in `@git`")),
                        }
                    }
                    let url = url.unwrap_or_else(|| {
                        if !seen.contains("url") {
                            self.error(loc.clone(), "`@git` is missing required field `url`");
                        }
                        Spanned::new(String::new(), loc.clone())
                    });
                    let git_ref = git_ref.unwrap_or_else(|| {
                        if !seen.contains("ref") {
                            self.error(loc.clone(), "`@git` is missing required field `ref`");
                        }
                        Spanned::new(String::new(), loc.clone())
                    });
                    Some(Spanned::new(
                        FetchSource::Git(GitSource {
                            url,
                            git_ref,
                            submodules,
                        }),
                        loc,
                    ))
                }
                "image" => {
                    let raw = self.expect_tagged_string(v, "image")?;
                    self.check_static_reference(&raw, &loc, "`@image`");
                    Some(Spanned::new(FetchSource::Image(raw), loc))
                }
                "per-platform" => {
                    let obj = self.expect_tagged_object(v, "per-platform")?;
                    let map =
                        self.parse_per_platform_map(obj, |ctx, val| ctx.parse_fetch_source(val));
                    Some(Spanned::new(FetchSource::PerPlatform(map), loc))
                }
                other => {
                    self.error(
                        loc,
                        format!(
                            "unknown tag `@{other}` in `from` (expected a URL, `@github`, `@git`, `@image`, or `@per-platform`)"
                        ),
                    );
                    None
                }
            },
        }
    }

    fn parse_per_platform_map<T, F>(
        &mut self,
        obj: &Object,
        mut parse_val: F,
    ) -> IndexMap<BuildPlatform, Spanned<T>>
    where
        F: FnMut(&mut Self, &Value) -> Option<Spanned<T>>,
    {
        let mut map = IndexMap::new();
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@per-platform`") else {
                continue;
            };
            let platform = match key.parse::<BuildPlatform>() {
                Ok(p) => p,
                Err(msg) => {
                    self.error(kloc, msg);
                    continue;
                }
            };
            if let Some(val) = parse_val(self, &entry.value) {
                map.insert(platform, val);
            }
        }
        map
    }

    fn parse_per_platform_string(
        &mut self,
        v: &Value,
        what: &str,
    ) -> Option<Spanned<PerPlatform<String>>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => self
                .expect_string(v, what)
                .map(|s| Spanned::new(PerPlatform::Single(s), loc)),
            Some(tag) if tag.name == "per-platform" => {
                let obj = self.expect_tagged_object(v, "per-platform")?;
                let map = self.parse_per_platform_map(obj, |ctx, val| {
                    let vloc = ctx.val_loc(val);
                    ctx.expect_string(val, what).map(|s| Spanned::new(s, vloc))
                });
                Some(Spanned::new(PerPlatform::Map(map), loc))
            }
            Some(tag) => {
                self.error(
                    loc,
                    format!(
                        "unknown tag `@{}` in {what}; expected a string or `@per-platform`",
                        tag.name
                    ),
                );
                None
            }
        }
    }

    fn parse_per_platform_sha256(&mut self, v: &Value) -> Option<Spanned<PerPlatform<String>>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => self
                .expect_sha256(v)
                .map(|s| Spanned::new(PerPlatform::Single(s), loc)),
            Some(tag) if tag.name == "per-platform" => {
                let obj = self.expect_tagged_object(v, "per-platform")?;
                let map = self.parse_per_platform_map(obj, |ctx, val| {
                    let vloc = ctx.val_loc(val);
                    ctx.expect_sha256(val).map(|s| Spanned::new(s, vloc))
                });
                Some(Spanned::new(PerPlatform::Map(map), loc))
            }
            Some(tag) => {
                self.error(
                    loc,
                    format!("unknown tag `@{}` in `sha256`; expected a 64-hex digest or `@per-platform`", tag.name),
                );
                None
            }
        }
    }

    fn parse_step_common_field(
        &mut self,
        key: &str,
        val: &Value,
        on: &mut Option<Spanned<On>>,
        step: &mut StepBuilder,
    ) -> bool {
        match key {
            "on" => *on = self.parse_on(val),
            "shell" => {
                let items = self.expect_string_seq(val, "`shell`");
                if items.is_empty() {
                    self.error(self.val_loc(val), "`shell` must not be empty");
                } else {
                    step.shell = Some(items);
                }
            }
            "args" => step.args = self.expect_arg_names(val, "`args`"),
            "env" => step.env = self.expect_string_map(val, "`env`"),
            "with" => step.with = self.expect_part_names(val, "`with`"),
            "source" => step.source = self.parse_source_files(val),
            "cache" => step.cache = self.parse_cache_map(val),
            "secrets" => step.secrets = self.parse_secrets(val),
            "ssh" => {
                if let Some(b) = self.expect_bool(val, "`ssh`") {
                    step.ssh = b;
                }
            }
            "network" => step.network = self.parse_network(val),
            "user" => {
                if let Some(s) = self.expect_string(val, "`user`") {
                    step.user = Some(Spanned::new(s, self.val_loc(val)));
                }
            }
            "workdir" => step.workdir = self.expect_absolute_path(val, "`workdir`"),
            "runs_on" => step.runs_on = self.parse_runs_on(val),
            "vcpus" => {
                if let Some(n) = self.expect_u32_range(val, "`vcpus`", 1, 256) {
                    step.vcpus = Some(Spanned::new(n, self.val_loc(val)));
                }
            }
            "memory" => step.memory = self.expect_size(val, "`memory`"),
            "scratch" => step.scratch = self.expect_size(val, "`scratch`"),
            "timeout" => {
                if let Some(n) = self.expect_u64_min(val, "`timeout`", 1) {
                    step.timeout = Some(Spanned::new(n, self.val_loc(val)));
                }
            }
            "platforms" => step.platforms = Some(self.expect_platforms(val, "`platforms`")),
            _ => return false,
        }
        true
    }

    fn parse_run_part(&mut self, name: &str, v: &Value) -> Option<Part> {
        let obj = self.expect_tagged_object(v, "run")?;
        let mut on = None;
        let mut run = None;
        let mut replaces = Vec::new();
        let mut builder = StepBuilder::default();
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, &format!("part `{name}`"))
            else {
                continue;
            };
            if key == "run" {
                run = self.parse_command(&entry.value, "`run`");
            } else if key == "replaces" {
                replaces = self.expect_absolute_path_seq(&entry.value, "`replaces`");
            } else if !self.parse_step_common_field(key, &entry.value, &mut on, &mut builder) {
                self.error(
                    kloc,
                    format!(
                        "unknown field `{other}` in `@run` part `{name}`",
                        other = key
                    ),
                );
            }
        }
        let loc = self.val_loc(v);
        let on = on.unwrap_or_else(|| {
            if !seen.contains("on") {
                self.error(
                    loc.clone(),
                    format!("`@run` part `{name}` is missing required field `on`"),
                );
            }
            Spanned::new(On::Part(String::new()), loc.clone())
        });
        let run = run.unwrap_or_else(|| {
            if !seen.contains("run") {
                self.error(
                    loc.clone(),
                    format!("`@run` part `{name}` is missing required field `run`"),
                );
            }
            Spanned::new(Command::Script(String::new()), loc)
        });
        let built = builder.finish(on);
        Some(Part {
            root: self.part_root.clone(),
            args: built.args,
            platforms: built.platforms,
            kind: PartKind::Run(RunPart {
                step: built.step,
                run,
                replaces,
            }),
        })
    }

    fn parse_system_part(&mut self, name: &str, v: &Value) -> Option<Part> {
        let obj = self.expect_tagged_object(v, "system")?;
        let mut on = None;
        let mut run = None;
        let mut files = None;
        let mut builder = StepBuilder::default();
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, &format!("part `{name}`"))
            else {
                continue;
            };
            if key == "run" {
                run = self.parse_command(&entry.value, "`run`");
            } else if key == "files" {
                files = Some(self.parse_files_map(&entry.value));
            } else if !self.parse_step_common_field(key, &entry.value, &mut on, &mut builder) {
                self.error(
                    kloc,
                    format!("unknown field `{key}` in `@system` part `{name}`"),
                );
            }
        }
        let loc = self.val_loc(v);
        let on = on.unwrap_or_else(|| {
            if !seen.contains("on") {
                self.error(
                    loc.clone(),
                    format!("`@system` part `{name}` is missing required field `on`"),
                );
            }
            Spanned::new(On::Part(String::new()), loc)
        });
        let built = builder.finish(on);
        Some(Part {
            root: self.part_root.clone(),
            args: built.args,
            platforms: built.platforms,
            kind: PartKind::System(SystemPart {
                step: built.step,
                run,
                files,
            }),
        })
    }

    fn parse_on(&mut self, v: &Value) -> Option<Spanned<On>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => {
                let name = self.expect_string(v, "`on`")?;
                if !is_valid_name(&name) {
                    self.error(loc.clone(), format!("invalid part name {name:?} in `on`"));
                }
                Some(Spanned::new(On::Part(name), loc))
            }
            Some(tag) => match tag.name.as_str() {
                "image" => {
                    let raw = self.expect_tagged_string(v, "image")?;
                    self.check_static_reference(&raw, &loc, "`@image`");
                    Some(Spanned::new(On::Image(raw), loc))
                }
                "per-platform" => {
                    let obj = self.expect_tagged_object(v, "per-platform")?;
                    let map = self.parse_per_platform_map(obj, |ctx, val| ctx.parse_on(val));
                    Some(Spanned::new(On::PerPlatform(map), loc))
                }
                other => {
                    self.error(
                        loc,
                        format!("unknown tag `@{other}` in `on` (expected a part name, `@image`, or `@per-platform`)"),
                    );
                    None
                }
            },
        }
    }

    fn parse_command(&mut self, v: &Value, what: &str) -> Option<Spanned<Command>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => match &v.payload {
                Some(Payload::Scalar(s)) => {
                    Some(Spanned::new(Command::Script(s.text.clone()), loc))
                }
                _ => {
                    self.error(
                        loc,
                        format!("{what} must be a script string or `@exec(...)`"),
                    );
                    None
                }
            },
            Some(tag) if tag.name == "exec" => {
                let items = self.expect_tagged_seq(v, "exec")?;
                if items.is_empty() {
                    self.error(loc, "`@exec` must contain at least a program name");
                    return None;
                }
                let mut argv = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(s) = self.expect_string(item, "`@exec`") {
                        argv.push(Spanned::new(s, self.val_loc(item)));
                    }
                }
                Some(Spanned::new(Command::Exec(argv), loc))
            }
            Some(tag) => {
                self.error(
                    loc,
                    format!(
                        "unknown tag `@{}` in {what} (expected a script string or `@exec(...)`)",
                        tag.name
                    ),
                );
                None
            }
        }
    }

    fn parse_network(&mut self, v: &Value) -> Option<Spanned<Network>> {
        let loc = self.val_loc(v);
        let Some(tag) = &v.tag else {
            self.error(
                loc,
                "`network` must be `@none`, `@egress`, or `@allow(...)`",
            );
            return None;
        };
        match tag.name.as_str() {
            "none" => {
                self.expect_unit_tag(v, "none");
                Some(Spanned::new(Network::None, loc))
            }
            "egress" => {
                self.expect_unit_tag(v, "egress");
                Some(Spanned::new(Network::Egress, loc))
            }
            "allow" => {
                let items = self.expect_tagged_seq(v, "allow")?;
                let mut hosts = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(s) = self.expect_string(item, "`@allow`") {
                        hosts.push(Spanned::new(s, self.val_loc(item)));
                    }
                }
                Some(Spanned::new(Network::Allow(hosts), loc))
            }
            other => {
                self.error(
                    loc,
                    format!("unknown `network` tag `@{other}` (expected `@none`, `@egress`, or `@allow`)"),
                );
                None
            }
        }
    }

    fn parse_source_files(&mut self, v: &Value) -> Option<Spanned<SourceFiles>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => {
                let globs = self.expect_string_seq(v, "`source`");
                Some(Spanned::new(SourceFiles::Globs(globs), loc))
            }
            Some(tag) if tag.name == "paths" => {
                let obj = self.expect_tagged_object(v, "paths")?;
                let mut include = None;
                let mut exclude = Vec::new();
                let mut seen = HashSet::new();
                for entry in &obj.entries {
                    let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@paths`") else {
                        continue;
                    };
                    match key {
                        "include" => {
                            include = Some(self.expect_string_seq(&entry.value, "`include`"))
                        }
                        "exclude" => exclude = self.expect_string_seq(&entry.value, "`exclude`"),
                        other => self.error(kloc, format!("unknown field `{other}` in `@paths`")),
                    }
                }
                let include = include.unwrap_or_else(|| {
                    if !seen.contains("include") {
                        self.error(loc.clone(), "`@paths` is missing required field `include`");
                    }
                    Vec::new()
                });
                Some(Spanned::new(SourceFiles::Paths { include, exclude }, loc))
            }
            Some(tag) => {
                self.error(
                    loc,
                    format!(
                        "unknown tag `@{}` in `source` (expected a sequence or `@paths{{...}}`)",
                        tag.name
                    ),
                );
                None
            }
        }
    }

    fn parse_cache_map(&mut self, v: &Value) -> Vec<(Spanned<String>, Spanned<String>)> {
        let Some(obj) = self.expect_object(v, "`cache`") else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(obj.entries.len());
        for entry in &obj.entries {
            let Some((path, kloc)) = self.expect_key(entry, &mut seen, "`cache`") else {
                continue;
            };
            if !is_valid_absolute_path(path) {
                self.error(
                    kloc.clone(),
                    format!("cache path {path:?} must be an absolute path starting with `/`"),
                );
            }
            if let Some(name) = self.expect_string(&entry.value, "`cache`") {
                let nloc = self.val_loc(&entry.value);
                if !is_valid_name(&name) {
                    self.error(
                        nloc,
                        format!("invalid cache name {name:?}; must match `[a-z0-9][a-z0-9._-]*`"),
                    );
                } else {
                    out.push((
                        Spanned::new(path.to_owned(), kloc),
                        Spanned::new(name, nloc),
                    ));
                }
            }
        }
        out
    }

    fn parse_secrets(&mut self, v: &Value) -> Vec<Spanned<Secret>> {
        if let Some(tag) = &v.tag {
            self.error(
                self.val_loc(v),
                format!("`secrets` expects a sequence, not `@{}`", tag.name),
            );
            return Vec::new();
        }
        let Some(Payload::Sequence(seq)) = &v.payload else {
            self.error(self.val_loc(v), "`secrets` must be a sequence `(...)`");
            return Vec::new();
        };
        let mut out = Vec::with_capacity(seq.items.len());
        for item in &seq.items {
            let iloc = self.val_loc(item);
            match &item.tag {
                None => {
                    if let Some(name) = self.expect_string(item, "`secrets`") {
                        if !is_valid_secret_name(&name) {
                            self.error(iloc, format!("invalid secret name {name:?}"));
                        } else {
                            out.push(Spanned::new(Secret::Required(name), iloc));
                        }
                    }
                }
                Some(tag) if tag.name == "optional" => {
                    if let Some(name) = self.expect_tagged_string(item, "optional") {
                        if !is_valid_secret_name(&name) {
                            self.error(iloc, format!("invalid secret name {name:?}"));
                        } else {
                            out.push(Spanned::new(Secret::Optional(name), iloc));
                        }
                    }
                }
                Some(tag) => {
                    self.error(
                        iloc,
                        format!(
                            "unknown tag `@{}` in `secrets`; expected a name or `@optional\"...\"`",
                            tag.name
                        ),
                    );
                }
            }
        }
        out
    }

    fn parse_runs_on(&mut self, v: &Value) -> Option<Spanned<RunsOn>> {
        let loc = self.val_loc(v);
        let Some(tag) = &v.tag else {
            self.error(loc, "`runs_on` must be `@target` or `@builder`");
            return None;
        };
        match tag.name.as_str() {
            "target" => {
                self.expect_unit_tag(v, "target");
                Some(Spanned::new(RunsOn::Target, loc))
            }
            "builder" => {
                self.expect_unit_tag(v, "builder");
                Some(Spanned::new(RunsOn::Builder, loc))
            }
            other => {
                self.error(
                    loc,
                    format!("unknown `runs_on` tag `@{other}` (expected `@target` or `@builder`)"),
                );
                None
            }
        }
    }

    fn parse_files_map(&mut self, v: &Value) -> Vec<(Spanned<String>, Spanned<FileSource>)> {
        let Some(obj) = self.expect_object(v, "`files`") else {
            return Vec::new();
        };
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(obj.entries.len());
        for entry in &obj.entries {
            let Some((dst, dloc)) = self.expect_key(entry, &mut seen, "`files`") else {
                continue;
            };
            if !is_valid_absolute_path(dst) {
                self.error(
                    dloc.clone(),
                    format!("file destination {dst:?} must be an absolute path starting with `/`"),
                );
            }
            if let Some(src) = self.parse_file_source(&entry.value) {
                out.push((Spanned::new(dst.to_owned(), dloc), src));
            }
        }
        out
    }

    fn parse_file_source(&mut self, v: &Value) -> Option<Spanned<FileSource>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => match &v.payload {
                Some(Payload::Scalar(s)) => {
                    Some(Spanned::new(FileSource::Path(s.text.clone()), loc))
                }
                Some(Payload::Sequence(_)) => {
                    let paths = self.expect_string_seq(v, "`files`");
                    Some(Spanned::new(FileSource::Paths(paths), loc))
                }
                _ => {
                    self.error(
                        loc,
                        "file source must be a path, sequence of paths, `@file{...}`, `@text{...}`, `@dir{...}`, or `@link\"...\"`",
                    );
                    None
                }
            },
            Some(tag) => match tag.name.as_str() {
                "file" => {
                    let obj = self.expect_tagged_object(v, "file")?;
                    let mut from = None;
                    let mut mode = None;
                    let mut owner = None;
                    let mut seen = HashSet::new();
                    for entry in &obj.entries {
                        let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@file`") else {
                            continue;
                        };
                        match key {
                            "from" => {
                                from = Some(self.expect_string_or_seq(&entry.value, "`from`"))
                            }
                            "mode" => mode = self.expect_mode(&entry.value),
                            "owner" => owner = self.expect_owner(&entry.value),
                            other => {
                                self.error(kloc, format!("unknown field `{other}` in `@file`"))
                            }
                        }
                    }
                    let from = from.unwrap_or_else(|| {
                        if !seen.contains("from") {
                            self.error(loc.clone(), "`@file` is missing required field `from`");
                        }
                        Vec::new()
                    });
                    Some(Spanned::new(FileSource::File { from, mode, owner }, loc))
                }
                "text" => {
                    let obj = self.expect_tagged_object(v, "text")?;
                    let mut content = None;
                    let mut mode = None;
                    let mut owner = None;
                    let mut seen = HashSet::new();
                    for entry in &obj.entries {
                        let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@text`") else {
                            continue;
                        };
                        match key {
                            "content" => {
                                if let Some(s) = self.expect_string(&entry.value, "`content`") {
                                    content = Some(Spanned::new(s, self.val_loc(&entry.value)));
                                }
                            }
                            "mode" => mode = self.expect_mode(&entry.value),
                            "owner" => owner = self.expect_owner(&entry.value),
                            other => {
                                self.error(kloc, format!("unknown field `{other}` in `@text`"))
                            }
                        }
                    }
                    let content = content.unwrap_or_else(|| {
                        if !seen.contains("content") {
                            self.error(loc.clone(), "`@text` is missing required field `content`");
                        }
                        Spanned::new(String::new(), loc.clone())
                    });
                    Some(Spanned::new(
                        FileSource::Text {
                            content,
                            mode,
                            owner,
                        },
                        loc,
                    ))
                }
                "dir" => {
                    let obj = self.expect_tagged_object(v, "dir")?;
                    let mut mode = None;
                    let mut owner = None;
                    let mut seen = HashSet::new();
                    for entry in &obj.entries {
                        let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`@dir`") else {
                            continue;
                        };
                        match key {
                            "mode" => mode = self.expect_mode(&entry.value),
                            "owner" => owner = self.expect_owner(&entry.value),
                            other => self.error(kloc, format!("unknown field `{other}` in `@dir`")),
                        }
                    }
                    Some(Spanned::new(FileSource::Dir { mode, owner }, loc))
                }
                "link" => {
                    let target = self.expect_tagged_string(v, "link")?;
                    Some(Spanned::new(FileSource::Link(target), loc))
                }
                other => {
                    self.error(
                        loc,
                        format!("unknown file source tag `@{other}` (expected `@file`, `@text`, `@dir`, or `@link`)"),
                    );
                    None
                }
            },
        }
    }

    fn parse_images_map(&mut self, v: &Value, out: &mut IndexMap<String, Spanned<Image>>) {
        let Some(obj) = self.expect_object(v, "`images`") else {
            return;
        };
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((name, loc)) = self.expect_key(entry, &mut seen, "`images`") else {
                continue;
            };
            if !is_valid_name(name) {
                self.error(
                    loc.clone(),
                    format!("invalid image name `{name}`; must match `[a-z0-9][a-z0-9._-]*`"),
                );
            }
            if let Some(img) = self.parse_image(name, &entry.value) {
                out.insert(name.to_owned(), Spanned::new(img, loc));
            }
        }
    }

    fn parse_image(&mut self, name: &str, v: &Value) -> Option<Image> {
        let obj = self.expect_object(v, &format!("image `{name}`"))?;
        let mut names = Vec::new();
        let mut platforms = None;
        let mut args = Vec::new();
        let mut base = None;
        let mut add = Vec::new();
        let mut env = Vec::new();
        let mut user = None;
        let mut workdir = None;
        let mut entrypoint = None;
        let mut command = None;
        let mut expose = Vec::new();
        let mut volumes = Vec::new();
        let mut labels = Vec::new();
        let mut annotations = Vec::new();
        let mut healthcheck = None;
        let mut stop_signal = None;
        let mut shell = None;
        let mut check = None;
        let mut compression = Compression::Gzip;
        let mut seen = HashSet::new();

        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, &format!("image `{name}`"))
            else {
                continue;
            };
            match key {
                "name" => {
                    names = self.expect_string_or_seq(&entry.value, "`name`");
                    for n in &names {
                        self.check_static_reference(&n.value, &n.loc, "`name`");
                    }
                }
                "platforms" => platforms = Some(self.expect_platforms(&entry.value, "`platforms`")),
                "args" => args = self.expect_arg_names(&entry.value, "`args`"),
                "base" => base = self.parse_image_base(&entry.value),
                "add" => add = self.expect_part_names(&entry.value, "`add`"),
                "env" => env = self.expect_string_map(&entry.value, "`env`"),
                "user" => {
                    if let Some(s) = self.expect_string(&entry.value, "`user`") {
                        user = Some(Spanned::new(s, self.val_loc(&entry.value)));
                    }
                }
                "workdir" => workdir = self.expect_absolute_path(&entry.value, "`workdir`"),
                "entrypoint" => {
                    entrypoint = Some(self.expect_string_seq(&entry.value, "`entrypoint`"))
                }
                "command" => command = Some(self.expect_string_seq(&entry.value, "`command`")),
                "expose" => {
                    let items = self.expect_string_seq(&entry.value, "`expose`");
                    for item in items {
                        if !item.value.contains('{') && !is_valid_expose(&item.value) {
                            self.error(
                                item.loc.clone(),
                                format!("invalid expose port specification {:?}", item.value),
                            );
                        }
                        expose.push(item);
                    }
                }
                "volumes" => volumes = self.expect_absolute_path_seq(&entry.value, "`volumes`"),
                "labels" => labels = self.expect_string_map(&entry.value, "`labels`"),
                "annotations" => {
                    annotations = self.expect_string_map(&entry.value, "`annotations`")
                }
                "healthcheck" => healthcheck = self.parse_image_healthcheck(&entry.value),
                "stop_signal" => {
                    if let Some(s) = self.expect_string(&entry.value, "`stop_signal`") {
                        stop_signal = Some(Spanned::new(s, self.val_loc(&entry.value)));
                    }
                }
                "shell" => {
                    let items = self.expect_string_seq(&entry.value, "`shell`");
                    if items.is_empty() {
                        self.error(self.val_loc(&entry.value), "`shell` must not be empty");
                    } else {
                        shell = Some(items);
                    }
                }
                "check" => check = self.parse_command(&entry.value, "`check`"),
                "compression" => {
                    if let Some(s) = self.expect_string(&entry.value, "`compression`") {
                        match s.as_str() {
                            "gzip" => compression = Compression::Gzip,
                            "zstd" => compression = Compression::Zstd,
                            _ => self.error(
                                self.val_loc(&entry.value),
                                format!("invalid `compression` {s:?}; expected `gzip` or `zstd`"),
                            ),
                        }
                    }
                }
                other => self.error(kloc, format!("unknown field `{other}` in image `{name}`")),
            }
        }

        let loc = self.val_loc(v);
        let platforms = platforms.unwrap_or_else(|| {
            if !seen.contains("platforms") {
                self.error(
                    loc.clone(),
                    format!("image `{name}` is missing required field `platforms`"),
                );
            }
            Vec::new()
        });
        let base = base.unwrap_or_else(|| {
            if !seen.contains("base") {
                self.error(
                    loc.clone(),
                    format!("image `{name}` is missing required field `base`"),
                );
            }
            Spanned::new(ImageBase::None, loc)
        });

        Some(Image {
            name: names,
            platforms,
            args,
            base,
            add,
            env,
            user,
            workdir,
            entrypoint,
            command,
            expose,
            volumes,
            labels,
            annotations,
            healthcheck,
            stop_signal,
            shell,
            check,
            compression,
        })
    }

    fn parse_image_base(&mut self, v: &Value) -> Option<Spanned<ImageBase>> {
        let loc = self.val_loc(v);
        match &v.tag {
            None => {
                let name = self.expect_string(v, "`base`")?;
                if !is_valid_name(&name) {
                    self.error(loc.clone(), format!("invalid part name {name:?} in `base`"));
                }
                Some(Spanned::new(ImageBase::Part(name), loc))
            }
            Some(tag) => match tag.name.as_str() {
                "none" => {
                    self.expect_unit_tag(v, "none");
                    Some(Spanned::new(ImageBase::None, loc))
                }
                "image" => {
                    let raw = self.expect_tagged_string(v, "image")?;
                    self.check_static_reference(&raw, &loc, "`@image`");
                    Some(Spanned::new(ImageBase::Image(raw), loc))
                }
                "per-platform" => {
                    let obj = self.expect_tagged_object(v, "per-platform")?;
                    let map = self.parse_per_platform_map(obj, |ctx, val| ctx.parse_on(val));
                    Some(Spanned::new(ImageBase::PerPlatform(map), loc))
                }
                other => {
                    self.error(
                        loc,
                        format!("unknown tag `@{other}` in `base` (expected a part name, `@none`, `@image`, or `@per-platform`)"),
                    );
                    None
                }
            },
        }
    }

    fn parse_image_healthcheck(&mut self, v: &Value) -> Option<Spanned<ImageHealthcheck>> {
        let loc = self.val_loc(v);
        if let Some(tag) = &v.tag {
            if tag.name == "none" {
                self.expect_unit_tag(v, "none");
                return Some(Spanned::new(ImageHealthcheck::None, loc));
            }
            self.error(
                loc,
                format!(
                    "unknown tag `@{}` in `healthcheck` (expected an object or `@none`)",
                    tag.name
                ),
            );
            return None;
        }
        let obj = self.expect_object(v, "`healthcheck`")?;
        let mut run = None;
        let mut interval = None;
        let mut timeout = None;
        let mut start_period = None;
        let mut start_interval = None;
        let mut retries = None;
        let mut seen = HashSet::new();
        for entry in &obj.entries {
            let Some((key, kloc)) = self.expect_key(entry, &mut seen, "`healthcheck`") else {
                continue;
            };
            match key {
                "run" => run = self.parse_command(&entry.value, "`healthcheck.run`"),
                "interval" => interval = self.expect_duration(&entry.value, "`interval`"),
                "timeout" => timeout = self.expect_duration(&entry.value, "`timeout`"),
                "start_period" => {
                    start_period = self.expect_duration(&entry.value, "`start_period`")
                }
                "start_interval" => {
                    start_interval = self.expect_duration(&entry.value, "`start_interval`")
                }
                "retries" => {
                    if let Some(n) = self.expect_u32_range(&entry.value, "`retries`", 1, u32::MAX) {
                        retries = Some(Spanned::new(n, self.val_loc(&entry.value)));
                    }
                }
                other => self.error(kloc, format!("unknown field `{other}` in `healthcheck`")),
            }
        }
        let run = run.unwrap_or_else(|| {
            if !seen.contains("run") {
                self.error(loc.clone(), "`healthcheck` is missing required field `run`");
            }
            Spanned::new(Command::Script(String::new()), loc.clone())
        });
        Some(Spanned::new(
            ImageHealthcheck::Check(Box::new(Healthcheck {
                run,
                interval,
                timeout,
                start_period,
                start_interval,
                retries,
            })),
            loc,
        ))
    }
}

#[derive(Default)]
struct StepBuilder {
    shell: Option<Vec<Spanned<String>>>,
    args: Vec<Spanned<String>>,
    env: Vec<(Spanned<String>, Spanned<String>)>,
    with: Vec<Spanned<String>>,
    source: Option<Spanned<SourceFiles>>,
    cache: Vec<(Spanned<String>, Spanned<String>)>,
    secrets: Vec<Spanned<Secret>>,
    ssh: bool,
    network: Option<Spanned<Network>>,
    user: Option<Spanned<String>>,
    workdir: Option<Spanned<String>>,
    runs_on: Option<Spanned<RunsOn>>,
    vcpus: Option<Spanned<u32>>,
    memory: Option<Spanned<String>>,
    scratch: Option<Spanned<String>>,
    timeout: Option<Spanned<u64>>,
    platforms: Option<Vec<Spanned<BuildPlatform>>>,
}

struct BuiltStep {
    args: Vec<Spanned<String>>,
    platforms: Option<Vec<Spanned<BuildPlatform>>>,
    step: StepCommon,
}

impl StepBuilder {
    fn finish(self, on: Spanned<On>) -> BuiltStep {
        BuiltStep {
            args: self.args,
            platforms: self.platforms,
            step: StepCommon {
                on,
                shell: self.shell,
                env: self.env,
                with: self.with,
                source: self.source,
                cache: self.cache,
                secrets: self.secrets,
                ssh: self.ssh,
                network: self.network,
                user: self.user,
                workdir: self.workdir,
                runs_on: self.runs_on,
                vcpus: self.vcpus,
                memory: self.memory,
                scratch: self.scratch,
                timeout: self.timeout,
            },
        }
    }
}

fn untagged_scalar(v: &Value) -> Option<&str> {
    if v.tag.is_some() {
        return None;
    }
    match &v.payload {
        Some(Payload::Scalar(s)) => Some(s.text.as_str()),
        _ => None,
    }
}

fn value_loc(file: &Path, source: &str, v: &Value) -> SourceLoc {
    let span = v
        .span
        .or_else(|| v.tag.as_ref().and_then(|t| t.span))
        .or(match &v.payload {
            Some(Payload::Scalar(s)) => s.span,
            Some(Payload::Sequence(s)) => s.span,
            Some(Payload::Object(o)) => o.span,
            None => None,
        });
    offset_to_loc(file, source, span)
}

pub(crate) fn offset_to_loc(file: &Path, source: &str, span: Option<Span>) -> SourceLoc {
    let Some(span) = span else {
        return SourceLoc::new(file.to_path_buf(), 1, 1);
    };
    let clamped = (span.start as usize).min(source.len());
    let offset = source.floor_char_boundary(clamped);
    let prefix = &source[..offset];
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let column = prefix
        .rsplit('\n')
        .next()
        .map_or(1, |tail| tail.chars().count() + 1);
    SourceLoc::new(file.to_path_buf(), line, column)
}

/// `[a-z0-9][a-z0-9._-]*` — part, image, and cache names.
// [spec:ars:syn:build.recipe.syntax]
pub fn is_valid_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `[A-Za-z0-9][A-Za-z0-9._-]*` — secret and token names.
pub fn is_valid_secret_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `/.*` without NUL bytes.
pub fn is_valid_absolute_path(s: &str) -> bool {
    s.starts_with('/') && !s.bytes().any(|b| b == 0)
}

/// `0?[0-7]{3,4}` — octal file mode.
pub fn is_valid_mode(s: &str) -> bool {
    let rest = s.strip_prefix('0').unwrap_or(s);
    (3..=4).contains(&rest.len()) && rest.bytes().all(|b| matches!(b, b'0'..=b'7'))
}

/// `[0-9]+(:[0-9]+)?` with valid `u32` numeric IDs.
pub fn is_valid_owner(s: &str) -> bool {
    let check_num = |n: &str| {
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && n.parse::<u32>().is_ok()
    };
    match s.split_once(':') {
        Some((uid, gid)) => check_num(uid) && check_num(gid),
        None => check_num(s),
    }
}

/// `[0-9a-f]{64}` — lowercase hex SHA-256 digest.
pub fn is_valid_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `[0-9]+[KMGT]?` — non-zero byte size with optional unit suffix.
pub fn is_valid_size(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let digits = s.strip_suffix(['K', 'M', 'G', 'T']).unwrap_or(s);
    !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|n| n > 0)
}

/// `([0-9]+(ms|s|m|h))+` — Go/Docker-style positive duration.
pub fn is_valid_duration(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let bytes = s.as_bytes();
    let mut i = 0;
    let mut any_nonzero = false;
    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return false;
        }
        let Ok(n) = s[num_start..i].parse::<u64>() else {
            return false;
        };
        if n > 0 {
            any_nonzero = true;
        }
        if s[i..].starts_with("ms") {
            i += 2;
        } else if i < bytes.len() && matches!(bytes[i], b's' | b'm' | b'h') {
            i += 1;
        } else {
            return false;
        }
    }
    any_nonzero
}

/// `[0-9]+(-[0-9]+)?(/(tcp|udp|sctp))?` with ports in `1..=65535`.
pub fn is_valid_expose(s: &str) -> bool {
    let ports = match s.split_once('/') {
        Some((p, "tcp" | "udp" | "sctp")) => p,
        Some(_) => return false,
        None => s,
    };
    let parse_port = |p: &str| {
        !p.is_empty()
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u16>().ok().filter(|&n| n >= 1).is_some()
    };
    match ports.split_once('-') {
        Some((a, b)) => {
            if !parse_port(a) || !parse_port(b) {
                return false;
            }
            a.parse::<u16>().unwrap() <= b.parse::<u16>().unwrap()
        }
        None => parse_port(ports),
    }
}
