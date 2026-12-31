//! Recipe loading with recursive `include` handling and full semantic
//! validation ([spec:ars:req:build.recipe.validate],
//! [spec:ars:sem:build.recipe.include], [spec:ars:req:build.args],
//! [spec:ars:syn:build.placeholders], [spec:ars:sem:build.per-platform]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use indexmap::IndexMap;

use super::args::{
    BuildContext, ResolvedImage, ResolvedPart, is_builtin_arg, validate_placeholders,
};
use super::model::{
    ArgDefault, BuildPlatform, Command, Diagnostic, FetchPart, FetchSource, FileSource, FilesPart,
    Image, ImageBase, ImageHealthcheck, LoadReport, Network, On, Part, PartKind, PerPlatform,
    Recipe, RunPart, SourceFiles, SourceLoc, Spanned, StepCommon, SystemPart, Warning,
};
use super::parse::{normalize_path, parse_file};

/// Load a recipe file together with all of its `include` files and validate
/// the whole recipe before anything is fetched, run, or written.
// [spec:ars:def:build.recipe]
// [spec:ars:req:build.recipe.validate]
// [spec:ars:sem:build.recipe.include]
pub fn load_recipe(path: &Path) -> Result<LoadReport, Vec<Diagnostic>> {
    let mut diagnostics = Vec::new();
    let source = match fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) => {
            return Err(vec![Diagnostic::new(
                SourceLoc::new(path.to_path_buf(), 1, 1),
                format!("reading recipe: {e}"),
            )]);
        }
    };

    let main_canon = canonical_or_normalized(path);
    let mut visited = HashSet::new();
    visited.insert(main_canon);

    let main_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let parsed_main = parse_file(path, main_dir, &source, &mut diagnostics);
    let root = normalize_path(
        &main_dir.join(
            parsed_main
                .root
                .as_ref()
                .map(|s| s.value.as_str())
                .unwrap_or("."),
        ),
    );

    let mut args: IndexMap<String, Spanned<ArgDefault>> = IndexMap::new();
    let mut parts: IndexMap<String, Spanned<Part>> = IndexMap::new();
    merge_args(&mut args, parsed_main.args, &mut diagnostics);
    merge_parts(&mut parts, parsed_main.parts, &mut diagnostics);

    load_includes(
        main_dir,
        &parsed_main.include,
        &mut visited,
        &mut args,
        &mut parts,
        &mut diagnostics,
    );

    let recipe = Recipe {
        path: path.to_path_buf(),
        root,
        store: parsed_main.store,
        args,
        parts,
        images: parsed_main.images,
    };

    let warnings = validate_recipe(&recipe, &mut diagnostics);
    if diagnostics.is_empty() {
        Ok(LoadReport { recipe, warnings })
    } else {
        Err(diagnostics)
    }
}

/// Parse and validate an in-memory recipe string (with no filesystem includes).
pub fn parse_recipe_str(path: &Path, source: &str) -> Result<LoadReport, Vec<Diagnostic>> {
    let mut diagnostics = Vec::new();
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let parsed = parse_file(path, dir, source, &mut diagnostics);
    for inc in &parsed.include {
        diagnostics.push(Diagnostic::new(
            inc.loc.clone(),
            format!(
                "cannot resolve `include` {:?} without a filesystem recipe",
                inc.value
            ),
        ));
    }
    let root = normalize_path(
        &dir.join(
            parsed
                .root
                .as_ref()
                .map(|s| s.value.as_str())
                .unwrap_or("."),
        ),
    );
    let recipe = Recipe {
        path: path.to_path_buf(),
        root,
        store: parsed.store,
        args: parsed.args,
        parts: parsed.parts,
        images: parsed.images,
    };
    let warnings = validate_recipe(&recipe, &mut diagnostics);
    if diagnostics.is_empty() {
        Ok(LoadReport { recipe, warnings })
    } else {
        Err(diagnostics)
    }
}

/// Output of `check_recipe`: validated recipe, warnings, and resolved targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub recipe: Recipe,
    pub warnings: Vec<Warning>,
    pub images: Vec<ResolvedImage>,
    pub parts: Vec<ResolvedPart>,
}

/// Load, validate, and resolve selected images and parts against `--arg`
/// overrides without fetching, running, or writing anything.
// [spec:ars:req:build.recipe.validate]
// [spec:ars:req:build.args]
pub fn check_recipe(
    path: &Path,
    arg_overrides: &BTreeMap<String, String>,
    selected_images: &[String],
    selected_platforms: &[BuildPlatform],
    builder_os: &str,
    builder_arch: &str,
) -> Result<CheckReport, Vec<Diagnostic>> {
    let LoadReport { recipe, warnings } = load_recipe(path)?;
    let mut diagnostics = Vec::new();
    let file_loc = SourceLoc::new(path.to_path_buf(), 1, 1);

    for arg_name in arg_overrides.keys() {
        if is_builtin_arg(arg_name) {
            diagnostics.push(Diagnostic::new(
                file_loc.clone(),
                format!("`{arg_name}` is a built-in platform arg and cannot be set with `--arg`"),
            ));
        } else if !recipe.args.contains_key(arg_name) {
            diagnostics.push(Diagnostic::new(
                file_loc.clone(),
                format!("unknown `--arg` `{arg_name}` (not declared in `args`)"),
            ));
        }
    }

    let image_names: Vec<String> = if selected_images.is_empty() {
        recipe.images.keys().cloned().collect()
    } else {
        for name in selected_images {
            if !recipe.images.contains_key(name) {
                diagnostics.push(Diagnostic::new(
                    file_loc.clone(),
                    format!("unknown image `{name}`"),
                ));
            }
        }
        selected_images
            .iter()
            .filter(|n| recipe.images.contains_key(n.as_str()))
            .cloned()
            .collect()
    };

    let mut resolved_images = Vec::new();
    let mut resolved_parts = Vec::new();
    let mut seen_parts = HashSet::new();

    for img_name in &image_names {
        let img = &recipe.images[img_name].value;
        let platforms: Vec<BuildPlatform> = if selected_platforms.is_empty() {
            img.platforms.iter().map(|p| p.value).collect()
        } else {
            let mut out = Vec::new();
            for &p in selected_platforms {
                if img.platforms.iter().any(|ip| ip.value == p) {
                    out.push(p);
                } else {
                    diagnostics.push(Diagnostic::new(
                        recipe.images[img_name].loc.clone(),
                        format!("image `{img_name}` does not build for platform `{p}`"),
                    ));
                }
            }
            out
        };

        for platform in platforms {
            let ctx = BuildContext::with_builder(platform, builder_os, builder_arch);
            match recipe.resolve_image(img_name, &ctx, arg_overrides) {
                Ok(resolved) => {
                    let needed = reachable_parts_for_image(&recipe, img, platform);
                    for part_name in needed {
                        if seen_parts.insert((part_name.clone(), platform)) {
                            match recipe.resolve_part(&part_name, &ctx, arg_overrides) {
                                Ok(rp) => resolved_parts.push(rp),
                                Err(mut errs) => diagnostics.append(&mut errs),
                            }
                        }
                    }
                    resolved_images.push(resolved);
                }
                Err(mut errs) => diagnostics.append(&mut errs),
            }
        }
    }

    if diagnostics.is_empty() {
        Ok(CheckReport {
            recipe,
            warnings,
            images: resolved_images,
            parts: resolved_parts,
        })
    } else {
        Err(diagnostics)
    }
}

// [spec:ars:sem:build.recipe.include]
fn load_includes(
    base_dir: &Path,
    includes: &[Spanned<String>],
    visited: &mut HashSet<PathBuf>,
    args: &mut IndexMap<String, Spanned<ArgDefault>>,
    parts: &mut IndexMap<String, Spanned<Part>>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for inc in includes {
        let inc_path = normalize_path(&base_dir.join(&inc.value));
        let canon = canonical_or_normalized(&inc_path);
        // A file included twice counts once.
        if !visited.insert(canon) {
            continue;
        }
        let source = match fs::read_to_string(&inc_path) {
            Ok(s) => s,
            Err(e) => {
                diagnostics.push(Diagnostic::new(
                    inc.loc.clone(),
                    format!("reading included file `{}`: {e}", inc_path.display()),
                ));
                continue;
            }
        };
        let inc_dir = inc_path.parent().unwrap_or_else(|| Path::new("."));
        let parsed = parse_file(&inc_path, inc_dir, &source, diagnostics);
        if let Some(images_loc) = parsed.images_loc {
            diagnostics.push(Diagnostic::new(
                images_loc,
                "an included file must not define `images`",
            ));
        }
        if let Some(store) = parsed.store {
            diagnostics.push(Diagnostic::new(
                store.loc,
                "an included file must not define `store`",
            ));
        }
        merge_args(args, parsed.args, diagnostics);
        merge_parts(parts, parsed.parts, diagnostics);
        load_includes(inc_dir, &parsed.include, visited, args, parts, diagnostics);
    }
}

fn canonical_or_normalized(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| normalize_path(path))
}

fn merge_args(
    into: &mut IndexMap<String, Spanned<ArgDefault>>,
    from: IndexMap<String, Spanned<ArgDefault>>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (name, val) in from {
        if let Some(first) = into.get(&name) {
            diagnostics.push(Diagnostic::new(
                val.loc,
                format!("duplicate arg `{name}` (first defined at {})", first.loc),
            ));
        } else {
            into.insert(name, val);
        }
    }
}

fn merge_parts(
    into: &mut IndexMap<String, Spanned<Part>>,
    from: IndexMap<String, Spanned<Part>>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (name, val) in from {
        if let Some(first) = into.get(&name) {
            diagnostics.push(Diagnostic::new(
                val.loc,
                format!("duplicate part `{name}` (first defined at {})", first.loc),
            ));
        } else {
            into.insert(name, val);
        }
    }
}

// [spec:ars:req:build.recipe.validate]
fn validate_recipe(recipe: &Recipe, diagnostics: &mut Vec<Diagnostic>) -> Vec<Warning> {
    // Built-in args cannot be redeclared in `args`.
    for (name, val) in &recipe.args {
        if is_builtin_arg(name) {
            diagnostics.push(Diagnostic::new(
                val.loc.clone(),
                format!("`{name}` is a built-in arg and must not be declared in `args`"),
            ));
        }
    }

    for (name, spanned_part) in &recipe.parts {
        validate_part(recipe, name, spanned_part, diagnostics);
    }

    detect_part_cycles(recipe, diagnostics);

    for (name, spanned_img) in &recipe.images {
        validate_image(recipe, name, spanned_img, diagnostics);
    }

    // Warn about every part that no image uses on any of its platforms.
    let mut used = HashSet::new();
    for spanned_img in recipe.images.values() {
        for p in &spanned_img.value.platforms {
            for part_name in reachable_parts_for_image(recipe, &spanned_img.value, p.value) {
                used.insert(part_name);
            }
        }
    }
    let mut warnings = Vec::new();
    for (name, spanned_part) in &recipe.parts {
        if !used.contains(name) {
            warnings.push(Warning::new(
                spanned_part.loc.clone(),
                format!("part `{name}` is not used by any image"),
            ));
        }
    }
    warnings
}

fn check_arg_list<'a>(
    recipe: &Recipe,
    args: &'a [Spanned<String>],
    owner: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> HashSet<&'a str> {
    let mut listed = HashSet::new();
    for arg in args {
        if !listed.insert(arg.value.as_str()) {
            diagnostics.push(Diagnostic::new(
                arg.loc.clone(),
                format!("{owner} lists arg `{}` more than once", arg.value),
            ));
        }
        if !is_builtin_arg(&arg.value) && !recipe.args.contains_key(&arg.value) {
            diagnostics.push(Diagnostic::new(
                arg.loc.clone(),
                format!("{owner} references undeclared arg `{}`", arg.value),
            ));
        }
    }
    listed
}

fn check_unique_platforms(
    platforms: &[Spanned<BuildPlatform>],
    owner: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let mut seen = HashSet::new();
    for p in platforms {
        if !seen.insert(p.value) {
            diagnostics.push(Diagnostic::new(
                p.loc.clone(),
                format!("{owner} lists platform `{}` more than once", p.value),
            ));
        }
    }
}

fn validate_part(
    recipe: &Recipe,
    name: &str,
    spanned: &Spanned<Part>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let part = &spanned.value;
    let owner = format!("part `{name}`");
    let listed_args = check_arg_list(recipe, &part.args, &owner, diagnostics);

    if let Some(platforms) = &part.platforms {
        if platforms.is_empty() {
            diagnostics.push(Diagnostic::new(
                spanned.loc.clone(),
                format!("{owner} `platforms` must not be empty"),
            ));
        }
        check_unique_platforms(platforms, &owner, diagnostics);
    }

    match &part.kind {
        PartKind::Files(FilesPart { files, replaces }) => {
            validate_files_placeholders(files, &listed_args, diagnostics);
            for r in replaces {
                validate_placeholders(&r.value, &r.loc, &listed_args, false, diagnostics);
            }
        }
        PartKind::Fetch(FetchPart {
            from,
            files,
            sha256,
            replaces,
            ..
        }) => {
            validate_fetch_source_placeholders(from, &listed_args, diagnostics);
            validate_files_placeholders(files, &listed_args, diagnostics);
            for r in replaces {
                validate_placeholders(&r.value, &r.loc, &listed_args, false, diagnostics);
            }
            if let Some(platforms) = &part.platforms {
                for p in platforms {
                    validate_fetch_source_platform(from, p.value, name, diagnostics);
                    if let Some(sha) = sha256
                        && sha.value.for_platform(p.value).is_none()
                    {
                        diagnostics.push(Diagnostic::new(
                            sha.loc.clone(),
                            format!(
                                "part `{name}` `sha256` `@per-platform` has no entry for `{}`",
                                p.value
                            ),
                        ));
                    }
                }
            }
        }
        PartKind::Run(RunPart {
            step,
            run,
            replaces,
        }) => {
            validate_step(recipe, name, part, step, &listed_args, diagnostics);
            validate_command_placeholders(run, &listed_args, diagnostics);
            for r in replaces {
                validate_placeholders(&r.value, &r.loc, &listed_args, false, diagnostics);
            }
        }
        PartKind::System(SystemPart { step, run, files }) => {
            if run.is_none() && files.is_none() {
                diagnostics.push(Diagnostic::new(
                    spanned.loc.clone(),
                    format!("`@system` part `{name}` must have `run`, `files`, or both"),
                ));
            }
            validate_step(recipe, name, part, step, &listed_args, diagnostics);
            if let Some(cmd) = run {
                validate_command_placeholders(cmd, &listed_args, diagnostics);
            }
            if let Some(f) = files {
                validate_files_placeholders(f, &listed_args, diagnostics);
            }
        }
    }
}

fn validate_step(
    recipe: &Recipe,
    part_name: &str,
    part: &Part,
    step: &StepCommon,
    listed_args: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    validate_on(
        recipe,
        &step.on,
        &format!("part `{part_name}` `on`"),
        listed_args,
        diagnostics,
    );

    let mut seen_with = HashSet::new();
    for dep in &step.with {
        if !seen_with.insert(dep.value.as_str()) {
            diagnostics.push(Diagnostic::new(
                dep.loc.clone(),
                format!(
                    "part `{part_name}` lists `{}` in `with` more than once",
                    dep.value
                ),
            ));
        }
        match recipe.parts.get(&dep.value) {
            None => diagnostics.push(Diagnostic::new(
                dep.loc.clone(),
                format!(
                    "part `{part_name}` `with` references unknown part `{}`",
                    dep.value
                ),
            )),
            Some(target) if target.value.is_system() => diagnostics.push(Diagnostic::new(
                dep.loc.clone(),
                format!(
                    "part `{part_name}` `with` cannot name `@system` part `{}`; use `on` instead",
                    dep.value
                ),
            )),
            Some(_) => {}
        }
    }

    let mut seen_secrets = HashSet::new();
    for secret in &step.secrets {
        let sname = secret.value.name();
        if !seen_secrets.insert(sname) {
            diagnostics.push(Diagnostic::new(
                secret.loc.clone(),
                format!("part `{part_name}` lists secret `{sname}` more than once"),
            ));
        }
    }

    if let Some(shell) = &step.shell {
        for s in shell {
            validate_placeholders(&s.value, &s.loc, listed_args, false, diagnostics);
        }
    }
    for (_, v) in &step.env {
        validate_placeholders(&v.value, &v.loc, listed_args, false, diagnostics);
    }
    if let Some(source) = &step.source {
        match &source.value {
            SourceFiles::Globs(globs) => {
                for g in globs {
                    validate_placeholders(&g.value, &g.loc, listed_args, false, diagnostics);
                }
            }
            SourceFiles::Paths { include, exclude } => {
                for g in include.iter().chain(exclude.iter()) {
                    validate_placeholders(&g.value, &g.loc, listed_args, false, diagnostics);
                }
            }
        }
    }
    for (path, _) in &step.cache {
        validate_placeholders(&path.value, &path.loc, listed_args, false, diagnostics);
    }
    if let Some(Spanned {
        value: Network::Allow(hosts),
        ..
    }) = &step.network
    {
        for h in hosts {
            validate_placeholders(&h.value, &h.loc, listed_args, false, diagnostics);
        }
    }
    if let Some(user) = &step.user {
        validate_placeholders(&user.value, &user.loc, listed_args, false, diagnostics);
    }
    if let Some(workdir) = &step.workdir {
        validate_placeholders(
            &workdir.value,
            &workdir.loc,
            listed_args,
            false,
            diagnostics,
        );
    }

    // If this part explicitly declares `platforms`, validate its `on` and `with`
    // for every platform it claims to support.
    if let Some(platforms) = &part.platforms {
        for p in platforms {
            validate_on_platform(recipe, &step.on, p.value, part_name, diagnostics);
            for dep in &step.with {
                if let Some(target) = recipe.parts.get(&dep.value)
                    && !target.value.allows_platform(p.value)
                {
                    diagnostics.push(Diagnostic::new(
                        dep.loc.clone(),
                        format!(
                            "part `{part_name}` needs `{}` on `{}`, but `{}` excludes that platform",
                            dep.value, p.value, dep.value
                        ),
                    ));
                }
            }
        }
    }
}

fn validate_on(
    recipe: &Recipe,
    on: &Spanned<On>,
    context: &str,
    listed_args: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match &on.value {
        On::Part(target_name) => {
            if target_name.is_empty() {
                return;
            }
            match recipe.parts.get(target_name) {
                None => diagnostics.push(Diagnostic::new(
                    on.loc.clone(),
                    format!("{context} references unknown part `{target_name}`"),
                )),
                Some(target) if !target.value.is_system() => diagnostics.push(Diagnostic::new(
                    on.loc.clone(),
                    format!(
                        "{context} must name a `@system` part, but `{target_name}` is `{}`",
                        target.value.kind_name()
                    ),
                )),
                Some(_) => {}
            }
        }
        On::Image(raw) => {
            validate_placeholders(raw, &on.loc, listed_args, false, diagnostics);
        }
        On::PerPlatform(map) => {
            for branch in map.values() {
                validate_on(recipe, branch, context, listed_args, diagnostics);
            }
        }
    }
}

fn validate_on_platform(
    recipe: &Recipe,
    on: &Spanned<On>,
    platform: BuildPlatform,
    owner: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match &on.value {
        On::Part(target_name) => {
            if let Some(target) = recipe.parts.get(target_name)
                && !target.value.allows_platform(platform)
            {
                diagnostics.push(Diagnostic::new(
                    on.loc.clone(),
                    format!(
                        "{owner} needs `{target_name}` on `{platform}`, but `{target_name}` excludes that platform"
                    ),
                ));
            }
        }
        On::Image(_) => {}
        On::PerPlatform(map) => match map.get(&platform) {
            Some(branch) => validate_on_platform(recipe, branch, platform, owner, diagnostics),
            None => diagnostics.push(Diagnostic::new(
                on.loc.clone(),
                format!("{owner} `@per-platform` has no entry for `{platform}`"),
            )),
        },
    }
}

fn validate_fetch_source_placeholders(
    src: &Spanned<FetchSource>,
    listed_args: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match &src.value {
        FetchSource::Url(u) | FetchSource::Image(u) => {
            validate_placeholders(u, &src.loc, listed_args, false, diagnostics);
        }
        FetchSource::Github(g) => {
            validate_placeholders(&g.repo.value, &g.repo.loc, listed_args, false, diagnostics);
            validate_placeholders(
                &g.release.value,
                &g.release.loc,
                listed_args,
                false,
                diagnostics,
            );
            match &g.asset.value {
                PerPlatform::Single(s) => {
                    validate_placeholders(s, &g.asset.loc, listed_args, false, diagnostics);
                }
                PerPlatform::Map(m) => {
                    for entry in m.values() {
                        validate_placeholders(
                            &entry.value,
                            &entry.loc,
                            listed_args,
                            false,
                            diagnostics,
                        );
                    }
                }
            }
        }
        FetchSource::Git(g) => {
            validate_placeholders(&g.url.value, &g.url.loc, listed_args, false, diagnostics);
            validate_placeholders(
                &g.git_ref.value,
                &g.git_ref.loc,
                listed_args,
                false,
                diagnostics,
            );
        }
        FetchSource::PerPlatform(m) => {
            for branch in m.values() {
                validate_fetch_source_placeholders(branch, listed_args, diagnostics);
            }
        }
    }
}

fn validate_fetch_source_platform(
    src: &Spanned<FetchSource>,
    platform: BuildPlatform,
    part_name: &str,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match &src.value {
        FetchSource::Url(_) | FetchSource::Git(_) | FetchSource::Image(_) => {}
        FetchSource::Github(g) => {
            if g.asset.value.for_platform(platform).is_none() {
                diagnostics.push(Diagnostic::new(
                    g.asset.loc.clone(),
                    format!(
                        "part `{part_name}` `asset` `@per-platform` has no entry for `{platform}`"
                    ),
                ));
            }
        }
        FetchSource::PerPlatform(map) => match map.get(&platform) {
            Some(branch) => {
                validate_fetch_source_platform(branch, platform, part_name, diagnostics)
            }
            None => diagnostics.push(Diagnostic::new(
                src.loc.clone(),
                format!("part `{part_name}` `from` `@per-platform` has no entry for `{platform}`"),
            )),
        },
    }
}

fn validate_files_placeholders(
    files: &[(Spanned<String>, Spanned<FileSource>)],
    listed_args: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    for (dst, src) in files {
        validate_placeholders(&dst.value, &dst.loc, listed_args, false, diagnostics);
        match &src.value {
            FileSource::Path(p) | FileSource::Link(p) => {
                validate_placeholders(p, &src.loc, listed_args, false, diagnostics);
            }
            FileSource::Paths(ps) | FileSource::File { from: ps, .. } => {
                for p in ps {
                    validate_placeholders(&p.value, &p.loc, listed_args, false, diagnostics);
                }
            }
            FileSource::Text { content, .. } => {
                validate_placeholders(
                    &content.value,
                    &content.loc,
                    listed_args,
                    false,
                    diagnostics,
                );
            }
            FileSource::Dir { .. } => {}
        }
    }
}

fn validate_command_placeholders(
    cmd: &Spanned<Command>,
    listed_args: &HashSet<&str>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    // [spec:ars:syn:build.placeholders]
    // Script commands are passed to the shell untouched; only `@exec` argv gets
    // `{NAME}` placeholder expansion.
    if let Command::Exec(argv) = &cmd.value {
        for arg in argv {
            validate_placeholders(&arg.value, &arg.loc, listed_args, false, diagnostics);
        }
    }
}

fn validate_image(
    recipe: &Recipe,
    name: &str,
    spanned: &Spanned<Image>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let img = &spanned.value;
    let owner = format!("image `{name}`");

    if img.platforms.is_empty() {
        diagnostics.push(Diagnostic::new(
            spanned.loc.clone(),
            format!("{owner} `platforms` must list at least one platform"),
        ));
    }
    check_unique_platforms(&img.platforms, &owner, diagnostics);

    let listed_args = check_arg_list(recipe, &img.args, &owner, diagnostics);

    for n in &img.name {
        validate_placeholders(&n.value, &n.loc, &listed_args, false, diagnostics);
    }

    match &img.base.value {
        ImageBase::None => {}
        ImageBase::Part(target_name) => {
            validate_on(
                recipe,
                &Spanned::new(On::Part(target_name.clone()), img.base.loc.clone()),
                &format!("{owner} `base`"),
                &listed_args,
                diagnostics,
            );
        }
        ImageBase::Image(raw) => {
            validate_placeholders(raw, &img.base.loc, &listed_args, false, diagnostics);
        }
        ImageBase::PerPlatform(map) => {
            for branch in map.values() {
                validate_on(
                    recipe,
                    branch,
                    &format!("{owner} `base`"),
                    &listed_args,
                    diagnostics,
                );
            }
        }
    }

    let mut seen_add = HashSet::new();
    for part_ref in &img.add {
        if !seen_add.insert(part_ref.value.as_str()) {
            diagnostics.push(Diagnostic::new(
                part_ref.loc.clone(),
                format!(
                    "{owner} lists part `{}` in `add` more than once",
                    part_ref.value
                ),
            ));
        }
        match recipe.parts.get(&part_ref.value) {
            None => diagnostics.push(Diagnostic::new(
                part_ref.loc.clone(),
                format!("{owner} `add` references unknown part `{}`", part_ref.value),
            )),
            Some(target) if target.value.is_system() => diagnostics.push(Diagnostic::new(
                part_ref.loc.clone(),
                format!(
                    "{owner} `add` cannot name `@system` part `{}`; use `base` instead",
                    part_ref.value
                ),
            )),
            Some(_) => {}
        }
    }

    // [spec:ars:syn:build.placeholders]
    // In an image's `env`, `{NAME}` not in `args` stands for the base's var.
    for (_, v) in &img.env {
        validate_placeholders(&v.value, &v.loc, &listed_args, true, diagnostics);
    }
    if let Some(u) = &img.user {
        validate_placeholders(&u.value, &u.loc, &listed_args, false, diagnostics);
    }
    if let Some(w) = &img.workdir {
        validate_placeholders(&w.value, &w.loc, &listed_args, false, diagnostics);
    }
    if let Some(ep) = &img.entrypoint {
        for s in ep {
            validate_placeholders(&s.value, &s.loc, &listed_args, false, diagnostics);
        }
    }
    if let Some(cmd) = &img.command {
        for s in cmd {
            validate_placeholders(&s.value, &s.loc, &listed_args, false, diagnostics);
        }
    }
    for e in &img.expose {
        validate_placeholders(&e.value, &e.loc, &listed_args, false, diagnostics);
    }
    for v in &img.volumes {
        validate_placeholders(&v.value, &v.loc, &listed_args, false, diagnostics);
    }
    for (_, v) in &img.labels {
        validate_placeholders(&v.value, &v.loc, &listed_args, false, diagnostics);
    }
    for (_, v) in &img.annotations {
        validate_placeholders(&v.value, &v.loc, &listed_args, false, diagnostics);
    }
    if let Some(Spanned {
        value: ImageHealthcheck::Check(hc),
        ..
    }) = &img.healthcheck
    {
        validate_command_placeholders(&hc.run, &listed_args, diagnostics);
    }
    if let Some(sig) = &img.stop_signal {
        validate_placeholders(&sig.value, &sig.loc, &listed_args, false, diagnostics);
    }
    if let Some(sh) = &img.shell {
        for s in sh {
            validate_placeholders(&s.value, &s.loc, &listed_args, false, diagnostics);
        }
    }
    if let Some(chk) = &img.check {
        validate_command_placeholders(chk, &listed_args, diagnostics);
    }

    // Per-platform validation for every platform this image builds for
    // ([spec:ars:sem:build.per-platform]).
    for p in &img.platforms {
        let mut checked_parts = HashSet::new();
        match &img.base.value {
            ImageBase::None | ImageBase::Image(_) => {}
            ImageBase::Part(base_part) => {
                validate_part_for_platform(
                    recipe,
                    base_part,
                    p.value,
                    &img.base.loc,
                    &format!("{owner} `base`"),
                    &mut checked_parts,
                    diagnostics,
                );
            }
            ImageBase::PerPlatform(map) => match map.get(&p.value) {
                Some(branch) => validate_on_tree_for_platform(
                    recipe,
                    branch,
                    p.value,
                    &format!("{owner} `base`"),
                    &mut checked_parts,
                    diagnostics,
                ),
                None => diagnostics.push(Diagnostic::new(
                    img.base.loc.clone(),
                    format!(
                        "{owner} `base` `@per-platform` has no entry for `{}`",
                        p.value
                    ),
                )),
            },
        }
        for part_ref in &img.add {
            if let Some(part) = recipe.parts.get(&part_ref.value) {
                // An image omits added parts whose `platforms` excludes `p`.
                if !part.value.allows_platform(p.value) {
                    continue;
                }
                validate_part_for_platform(
                    recipe,
                    &part_ref.value,
                    p.value,
                    &part_ref.loc,
                    &owner,
                    &mut checked_parts,
                    diagnostics,
                );
            }
        }
    }
}

fn validate_on_tree_for_platform(
    recipe: &Recipe,
    on: &Spanned<On>,
    platform: BuildPlatform,
    requester: &str,
    checked: &mut HashSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    match &on.value {
        On::Part(part_name) => {
            validate_part_for_platform(
                recipe,
                part_name,
                platform,
                &on.loc,
                requester,
                checked,
                diagnostics,
            );
        }
        On::Image(_) => {}
        On::PerPlatform(map) => match map.get(&platform) {
            Some(branch) => validate_on_tree_for_platform(
                recipe,
                branch,
                platform,
                requester,
                checked,
                diagnostics,
            ),
            None => diagnostics.push(Diagnostic::new(
                on.loc.clone(),
                format!("{requester} `@per-platform` has no entry for `{platform}`"),
            )),
        },
    }
}

fn validate_part_for_platform(
    recipe: &Recipe,
    part_name: &str,
    platform: BuildPlatform,
    use_loc: &SourceLoc,
    requester: &str,
    checked: &mut HashSet<String>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let Some(spanned) = recipe.parts.get(part_name) else {
        return;
    };
    let part = &spanned.value;
    if !part.allows_platform(platform) {
        diagnostics.push(Diagnostic::new(
            use_loc.clone(),
            format!(
                "{requester} needs part `{part_name}` on `{platform}`, but `{part_name}` excludes that platform"
            ),
        ));
        return;
    }
    if !checked.insert(part_name.to_owned()) {
        return;
    }
    match &part.kind {
        PartKind::Files(_) => {}
        PartKind::Fetch(FetchPart { from, sha256, .. }) => {
            if part.platforms.is_none() {
                validate_fetch_source_platform(from, platform, part_name, diagnostics);
                if let Some(sha) = sha256
                    && sha.value.for_platform(platform).is_none()
                {
                    diagnostics.push(Diagnostic::new(
                        sha.loc.clone(),
                        format!(
                            "part `{part_name}` `sha256` `@per-platform` has no entry for `{platform}`"
                        ),
                    ));
                }
            }
        }
        PartKind::Run(RunPart { step, .. }) | PartKind::System(SystemPart { step, .. }) => {
            let child_req = format!("part `{part_name}`");
            validate_on_tree_for_platform(
                recipe,
                &step.on,
                platform,
                &child_req,
                checked,
                diagnostics,
            );
            for dep in &step.with {
                validate_part_for_platform(
                    recipe,
                    &dep.value,
                    platform,
                    &dep.loc,
                    &child_req,
                    checked,
                    diagnostics,
                );
            }
        }
    }
}

fn direct_part_deps(part: &Part) -> Vec<(&str, &SourceLoc)> {
    let mut deps = Vec::new();
    let step = match &part.kind {
        PartKind::Run(RunPart { step, .. }) | PartKind::System(SystemPart { step, .. }) => step,
        PartKind::Files(_) | PartKind::Fetch(_) => return deps,
    };
    collect_on_part_refs(&step.on, &mut deps);
    for dep in &step.with {
        deps.push((dep.value.as_str(), &dep.loc));
    }
    deps
}

fn collect_on_part_refs<'a>(on: &'a Spanned<On>, out: &mut Vec<(&'a str, &'a SourceLoc)>) {
    match &on.value {
        On::Part(name) if !name.is_empty() => out.push((name.as_str(), &on.loc)),
        On::Part(_) | On::Image(_) => {}
        On::PerPlatform(map) => {
            for branch in map.values() {
                collect_on_part_refs(branch, out);
            }
        }
    }
}

// [spec:ars:req:build.recipe.validate]
fn detect_part_cycles(recipe: &Recipe, diagnostics: &mut Vec<Diagnostic>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Visiting,
        Done,
    }

    fn dfs<'a>(
        recipe: &'a Recipe,
        name: &'a str,
        state: &mut HashMap<&'a str, State>,
        stack: &mut Vec<&'a str>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        state.insert(name, State::Visiting);
        stack.push(name);
        if let Some(spanned) = recipe.parts.get(name) {
            for (dep, dep_loc) in direct_part_deps(&spanned.value) {
                if !recipe.parts.contains_key(dep) {
                    continue;
                }
                match state.get(dep).copied() {
                    Some(State::Visiting) => {
                        let start = stack.iter().position(|&n| n == dep).unwrap_or(0);
                        let mut chain: Vec<&str> = stack[start..].to_vec();
                        chain.push(dep);
                        diagnostics.push(Diagnostic::new(
                            dep_loc.clone(),
                            format!("dependency cycle between parts: {}", chain.join(" -> ")),
                        ));
                    }
                    Some(State::Done) => {}
                    None => dfs(recipe, dep, state, stack, diagnostics),
                }
            }
        }
        stack.pop();
        state.insert(name, State::Done);
    }

    let mut state = HashMap::new();
    let mut stack = Vec::new();
    for name in recipe.parts.keys() {
        if !state.contains_key(name.as_str()) {
            dfs(recipe, name.as_str(), &mut state, &mut stack, diagnostics);
        }
    }
}

fn reachable_parts_for_image(recipe: &Recipe, img: &Image, platform: BuildPlatform) -> Vec<String> {
    let mut visited = HashSet::new();
    let mut order = Vec::new();

    fn visit_on(
        recipe: &Recipe,
        on: &On,
        platform: BuildPlatform,
        visited: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) {
        match on {
            On::Part(p) => visit_part(recipe, p, platform, visited, order),
            On::Image(_) => {}
            On::PerPlatform(map) => {
                if let Some(branch) = map.get(&platform) {
                    visit_on(recipe, &branch.value, platform, visited, order);
                }
            }
        }
    }

    fn visit_part(
        recipe: &Recipe,
        name: &str,
        platform: BuildPlatform,
        visited: &mut HashSet<String>,
        order: &mut Vec<String>,
    ) {
        let Some(spanned) = recipe.parts.get(name) else {
            return;
        };
        if !spanned.value.allows_platform(platform) {
            return;
        }
        if !visited.insert(name.to_owned()) {
            return;
        }
        if let PartKind::Run(RunPart { step, .. }) | PartKind::System(SystemPart { step, .. }) =
            &spanned.value.kind
        {
            visit_on(recipe, &step.on.value, platform, visited, order);
            for dep in &step.with {
                visit_part(recipe, &dep.value, platform, visited, order);
            }
        }
        order.push(name.to_owned());
    }

    match &img.base.value {
        ImageBase::None | ImageBase::Image(_) => {}
        ImageBase::Part(p) => visit_part(recipe, p, platform, &mut visited, &mut order),
        ImageBase::PerPlatform(map) => {
            if let Some(branch) = map.get(&platform) {
                visit_on(recipe, &branch.value, platform, &mut visited, &mut order);
            }
        }
    }
    for part_ref in &img.add {
        visit_part(recipe, &part_ref.value, platform, &mut visited, &mut order);
    }
    order
}
