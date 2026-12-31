use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};

use super::args::{
    BuildContext, ResolvedCommand, ResolvedFetchSource, ResolvedImageBase, ResolvedPartKind,
    expand_image_env, expand_placeholders, parse_arg_override,
};
use super::lock::lock_path_for;
use super::model::{BuildPlatform, Compression, DEFAULT_RECIPE_FILE};
use super::parse::{
    is_valid_absolute_path, is_valid_duration, is_valid_expose, is_valid_mode, is_valid_name,
    is_valid_owner, is_valid_secret_name, is_valid_sha256, is_valid_size,
};
use super::schema::{self, LOCK_SCHEMA, RECIPE_SCHEMA};
use super::{check_recipe, load_recipe, parse_recipe_str};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn example_path(name: &str) -> PathBuf {
    repo_root().join("docs/examples/build").join(name)
}

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "arsonist-build-recipe-{label}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Complete recipe exercising every production of `recipe.schema.styx`.
const FULL_GRAMMAR_CORPUS: &str = r#"
root .
store ghcr.io/example/store

args {
    ver 1.2.3
    req @required
}

parts {
    sys @system{
        on @image"ubuntu:24.04"
        files {
            /etc/app.conf @text{content "ver={ver} {{literal}}", mode 0640, owner 1000:1000}
            /var/empty @dir{mode 0750, owner 1000}
            /usr/local/bin/alias @link"/usr/bin/true"
            /etc/plain file.txt
            /etc/multi/ (a.txt b.txt)
            /etc/custom @file{from (c.txt d.txt), mode 0644, owner 0:0}
        }
        run "echo $ver"
        shell (/bin/sh -eu)
        args (ver TARGETARCH BUILDPLATFORM)
        env {FOO "{ver}"}
        source @paths{
            include (src/**)
            exclude (**/*.tmp)
        }
        cache {/var/cache/apt apt-cache}
        secrets (tok @optional"opt-tok")
        ssh true
        network @egress
        user root
        workdir /src
        runs_on @target
        vcpus 4
        memory 4G
        scratch 16G
        timeout 600
        platforms (linux/amd64 linux/arm64)
    }

    static-files @files{
        files {
            /opt/a.txt a.txt
        }
        args (ver)
        replaces (/etc/old)
        platforms (linux/amd64 linux/arm64)
    }

    dl-url @fetch{
        from "https://example.com/{ver}/tool.tar.gz"
        files {/opt/tool/ **}
        unpack true
        strip 1
        sha256 @per-platform{
            linux/amd64 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
            linux/arm64 fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210
        }
        token gh-token
        args (ver)
        replaces (/opt/tool)
    }

    dl-gh @fetch{
        from @github{
            repo owner/project
            release v1.0.0
            asset @per-platform{
                linux/amd64 "tool-amd64.tgz"
                linux/arm64 "tool-arm64.tgz"
            }
        }
        files {/usr/local/bin/tool tool}
        unpack false
    }

    dl-git @fetch{
        from @git{
            url "https://github.com/owner/repo.git"
            ref main
            submodules true
        }
        files {/opt/src/ **}
    }

    dl-img @fetch{
        from @image"alpine:3.20"
        files {/bin/busybox /bin/busybox}
    }

    compiled @run{
        on @per-platform{
            linux/amd64 sys
            linux/arm64 sys
        }
        run @exec(/usr/bin/make "VER={ver}")
        args (ver)
        with (dl-git dl-img)
        source (Makefile src/**)
        network @allow(example.com 1.2.3.4/32)
        runs_on @builder
        replaces (/usr/local/bin/app)
    }

    amd64-only @files{
        files {/opt/x86.bin x86.bin}
        platforms (linux/amd64)
    }

    sys-files-only @system{
        on sys
        files {/etc/marker @text{content "ok"}}
        network @none
    }
}

images {
    full {
        name (ghcr.io/example/app:latest "ghcr.io/example/app:{ver}")
        platforms (linux/amd64 linux/arm64)
        args (ver req)
        base @per-platform{
            linux/amd64 sys-files-only
            linux/arm64 sys-files-only
        }
        add (static-files dl-url dl-gh compiled amd64-only)
        env {
            APP_VER "{ver}"
            PATH "/opt/bin:{PATH}"
            REQ "{req}"
        }
        user 1000:1000
        workdir /opt
        entrypoint (/usr/local/bin/app)
        command (--serve)
        expose (8080/tcp 9000-9005/udp)
        volumes (/var/lib/app)
        labels {org.example.ver "{ver}"}
        annotations {org.example.note "hello"}
        healthcheck {
            run @exec(/usr/local/bin/app health)
            interval 30s
            timeout 5s
            start_period 10s
            start_interval 2s
            retries 3
        }
        stop_signal SIGINT
        shell (/bin/sh -c)
        check "test -x /usr/local/bin/app"
        compression zstd
    }

    scratch-img {
        platforms (linux/amd64)
        base @none
        add (static-files)
        healthcheck @none
        compression gzip
    }
}
"#;

// [spec:ars:def:build.recipe/test]
#[test]
fn shipped_example_recipes_parse() -> Result<()> {
    struct ExampleFacts {
        ci_parts: usize,
        ci_images: usize,
        ci_warnings: usize,
        server_parts: usize,
        server_compression: Compression,
        kernel_platforms: Vec<BuildPlatform>,
        kernel_root_ends_with_kernel: bool,
    }
    fn produce() -> ExampleFacts {
        let ci = load_recipe(&example_path("ci.styx")).unwrap();
        let server = load_recipe(&example_path("server.styx")).unwrap();
        let kernel = load_recipe(&example_path("kernel.styx")).unwrap();
        ExampleFacts {
            ci_parts: ci.recipe.parts.len(),
            ci_images: ci.recipe.images.len(),
            ci_warnings: ci.warnings.len(),
            server_parts: server.recipe.parts.len(),
            server_compression: server.recipe.images["server"].value.compression,
            kernel_platforms: kernel.recipe.images["kernel"]
                .value
                .platforms
                .iter()
                .map(|p| p.value)
                .collect(),
            kernel_root_ends_with_kernel: kernel.recipe.root.ends_with("kernel"),
        }
    }
    fn check(
        ExampleFacts {
            ci_parts,
            ci_images,
            ci_warnings,
            server_parts,
            server_compression,
            kernel_platforms,
            kernel_root_ends_with_kernel,
        }: ExampleFacts,
    ) -> Result<()> {
        ensure!(ci_parts == 6);
        ensure!(ci_images == 1);
        ensure!(ci_warnings == 0);
        ensure!(server_parts == 5);
        ensure!(server_compression == Compression::Gzip);
        ensure!(kernel_platforms == vec![BuildPlatform::LinuxAmd64, BuildPlatform::LinuxArm64]);
        ensure!(kernel_root_ends_with_kernel);
        Ok(())
    }
    check(produce())
}

// [spec:ars:syn:build.recipe.syntax/test]
#[test]
fn syntax_corpus_and_identifier_properties() -> Result<()> {
    struct SyntaxFacts {
        default_file: &'static str,
        corpus_parts: usize,
        corpus_images: usize,
        corpus_warnings: usize,
        name_prop_ok: bool,
        format_checks_ok: bool,
    }
    fn produce() -> SyntaxFacts {
        let report = parse_recipe_str(Path::new("corpus.styx"), FULL_GRAMMAR_CORPUS).unwrap();

        let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let head_chars = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let tail_chars = b"abcdefghijklmnopqrstuvwxyz0123456789._-";
        let mut name_prop_ok = true;
        for _ in 0..200 {
            let len = (next() % 16) as usize;
            let mut s = String::with_capacity(len + 1);
            s.push(head_chars[(next() as usize) % head_chars.len()] as char);
            for _ in 0..len {
                s.push(tail_chars[(next() as usize) % tail_chars.len()] as char);
            }
            name_prop_ok &= is_valid_name(&s);
        }
        for bad in ["", "-a", ".a", "_a", "A", "aB", "a/b", "a b", "a:b"] {
            name_prop_ok &= !is_valid_name(bad);
        }

        let format_checks_ok = is_valid_mode("0755")
            && is_valid_mode("644")
            && is_valid_mode("1777")
            && is_valid_mode("04755")
            && !is_valid_mode("0799")
            && !is_valid_mode("75")
            && !is_valid_mode("077777")
            && is_valid_owner("0")
            && is_valid_owner("1000:1000")
            && !is_valid_owner("root:root")
            && !is_valid_owner("1000:")
            && is_valid_size("4G")
            && is_valid_size("512M")
            && is_valid_size("1024")
            && !is_valid_size("0")
            && !is_valid_size("4GB")
            && is_valid_duration("30s")
            && is_valid_duration("1m30s")
            && is_valid_duration("500ms")
            && !is_valid_duration("0s")
            && !is_valid_duration("30")
            && !is_valid_duration("5d")
            && is_valid_expose("80")
            && is_valid_expose("8080/tcp")
            && is_valid_expose("8000-8010/udp")
            && !is_valid_expose("0/tcp")
            && !is_valid_expose("70000")
            && !is_valid_expose("9000-8000/tcp")
            && !is_valid_expose("80/icmp")
            && is_valid_sha256(&"a".repeat(64))
            && !is_valid_sha256(&"A".repeat(64))
            && !is_valid_sha256(&"a".repeat(63))
            && is_valid_absolute_path("/usr/bin")
            && !is_valid_absolute_path("usr/bin")
            && is_valid_secret_name("GH_Token.1-a")
            && !is_valid_secret_name("-bad");

        SyntaxFacts {
            default_file: DEFAULT_RECIPE_FILE,
            corpus_parts: report.recipe.parts.len(),
            corpus_images: report.recipe.images.len(),
            corpus_warnings: report.warnings.len(),
            name_prop_ok,
            format_checks_ok,
        }
    }
    fn check(
        SyntaxFacts {
            default_file,
            corpus_parts,
            corpus_images,
            corpus_warnings,
            name_prop_ok,
            format_checks_ok,
        }: SyntaxFacts,
    ) -> Result<()> {
        ensure!(default_file == "image.styx");
        ensure!(corpus_parts == 9);
        ensure!(corpus_images == 2);
        ensure!(corpus_warnings == 0);
        ensure!(name_prop_ok);
        ensure!(format_checks_ok);
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:build.recipe.validate/test]
#[test]
fn validator_reports_faults_and_unused_warnings() -> Result<()> {
    struct ValidationFacts {
        multi_fault_count: usize,
        all_have_file_and_positive_loc: bool,
        catches_unknown_field: bool,
        catches_unknown_tag: bool,
        catches_tagged_string: bool,
        catches_bad_mode: bool,
        catches_empty_system: bool,
        catches_non_system_on: bool,
        catches_non_system_base: bool,
        catches_duplicate_add: bool,
        catches_missing_part: bool,
        catches_missing_arg: bool,
        catches_cycle: bool,
        unused_warning_present: bool,
        unused_warning_line: usize,
    }
    fn produce() -> ValidationFacts {
        let broken = r#"
bogus_top 1

args {
    dup a
    dup b
}

parts {
    f @files{
        files { /a @file{from x, mode 0799} }
        unknown_field 1
    }
    badtag @bogus{}
    emptysys @system{
        on @image"ubuntu:24.04"
    }
    badon @run{
        on f
        run @exec"not-a-seq"
        args (missing_arg)
    }
    cyc_a @system{
        on cyc_b
        run "true"
    }
    cyc_b @system{
        on cyc_a
        run "true"
    }
}

images {
    img {
        platforms (linux/amd64)
        base f
        add (f f nope)
    }
}
"#;
        let errs = parse_recipe_str(Path::new("broken.styx"), broken).unwrap_err();
        let has = |needle: &str| errs.iter().any(|d| d.message.contains(needle));

        let unused = r#"
parts {
    used @files{ files { /a a } }
    orphan @files{ files { /b b } }
}
images {
    i {
        platforms (linux/amd64)
        base @none
        add (used)
    }
}
"#;
        let ok = parse_recipe_str(Path::new("unused.styx"), unused).unwrap();
        let warn = ok.warnings.iter().find(|w| w.message.contains("orphan"));

        ValidationFacts {
            multi_fault_count: errs.len(),
            all_have_file_and_positive_loc: errs.iter().all(|d| {
                d.loc.file == Path::new("broken.styx") && d.loc.line >= 1 && d.loc.column >= 1
            }),
            catches_unknown_field: has("unknown top-level field `bogus_top`")
                && has("unknown field `unknown_field`"),
            catches_unknown_tag: has("unknown part tag `@bogus`"),
            catches_tagged_string: has("`@exec` must have a sequence payload"),
            catches_bad_mode: has("invalid file mode"),
            catches_empty_system: has("must have `run`, `files`, or both"),
            catches_non_system_on: has("`on` must name a `@system` part"),
            catches_non_system_base: has("`base` must name a `@system` part"),
            catches_duplicate_add: has("more than once"),
            catches_missing_part: has("unknown part `nope`"),
            catches_missing_arg: has("undeclared arg `missing_arg`"),
            catches_cycle: has("dependency cycle between parts"),
            unused_warning_present: warn.is_some(),
            unused_warning_line: warn.map_or(0, |w| w.loc.line),
        }
    }
    fn check(
        ValidationFacts {
            multi_fault_count,
            all_have_file_and_positive_loc,
            catches_unknown_field,
            catches_unknown_tag,
            catches_tagged_string,
            catches_bad_mode,
            catches_empty_system,
            catches_non_system_on,
            catches_non_system_base,
            catches_duplicate_add,
            catches_missing_part,
            catches_missing_arg,
            catches_cycle,
            unused_warning_present,
            unused_warning_line,
        }: ValidationFacts,
    ) -> Result<()> {
        ensure!(
            multi_fault_count >= 12,
            "only got {multi_fault_count} faults"
        );
        ensure!(all_have_file_and_positive_loc);
        ensure!(catches_unknown_field);
        ensure!(catches_unknown_tag);
        ensure!(catches_tagged_string);
        ensure!(catches_bad_mode);
        ensure!(catches_empty_system);
        ensure!(catches_non_system_on);
        ensure!(catches_non_system_base);
        ensure!(catches_duplicate_add);
        ensure!(catches_missing_part);
        ensure!(catches_missing_arg);
        ensure!(catches_cycle);
        ensure!(unused_warning_present);
        ensure!(unused_warning_line == 4);
        Ok(())
    }
    check(produce())
}

fn schema_object_fields(
    schema_doc: &styx_tree::Document,
    type_name: Option<&str>,
) -> BTreeSet<String> {
    let schema_obj = schema_doc.root.get("schema").unwrap().as_object().unwrap();
    let def = schema_obj
        .entries
        .iter()
        .find(|e| match type_name {
            None => e.key.tag.is_none() && e.key.payload.is_none(),
            Some(name) => e.key.as_str() == Some(name),
        })
        .unwrap_or_else(|| panic!("missing schema type {type_name:?}"));
    let obj = def.value.as_object().unwrap();
    obj.entries
        .iter()
        .map(|e| e.key.as_str().unwrap().to_owned())
        .collect()
}

fn schema_enum_tags(schema_doc: &styx_tree::Document, type_name: &str) -> BTreeSet<String> {
    let schema_obj = schema_doc.root.get("schema").unwrap().as_object().unwrap();
    let def = schema_obj
        .entries
        .iter()
        .find(|e| e.key.as_str() == Some(type_name))
        .unwrap_or_else(|| panic!("missing schema type {type_name}"));
    fn find_enum(v: &styx_tree::Value) -> Option<&styx_tree::Object> {
        if v.tag.as_ref().is_some_and(|t| t.name == "enum") {
            return v.as_object();
        }
        if v.tag.as_ref().is_some_and(|t| t.name == "union") {
            for item in &v.as_sequence()?.items {
                if item.tag.as_ref().is_some_and(|t| t.name == "enum") {
                    return item.as_object();
                }
            }
        }
        None
    }
    find_enum(&def.value)
        .unwrap_or_else(|| panic!("no @enum in {type_name}"))
        .entries
        .iter()
        .map(|e| e.key.as_str().unwrap().to_owned())
        .collect()
}

fn all_object_fields_documented(schema_doc: &styx_tree::Document) -> bool {
    fn check_val(v: &styx_tree::Value) -> bool {
        if v.tag.as_ref().is_some_and(|t| t.name == "object")
            && let Some(obj) = v.as_object()
        {
            for entry in &obj.entries {
                if entry
                    .doc_comment
                    .as_deref()
                    .is_none_or(|c| c.trim().is_empty())
                {
                    return false;
                }
                if !check_val(&entry.value) {
                    return false;
                }
            }
            return true;
        }
        match &v.payload {
            Some(styx_tree::Payload::Object(obj)) => {
                obj.entries.iter().all(|e| check_val(&e.value))
            }
            Some(styx_tree::Payload::Sequence(seq)) => seq.items.iter().all(check_val),
            _ => true,
        }
    }
    let schema_obj = schema_doc.root.get("schema").unwrap().as_object().unwrap();
    schema_obj.entries.iter().all(|e| check_val(&e.value))
}

fn to_set(slice: &[&str]) -> BTreeSet<String> {
    slice.iter().map(|s| (*s).to_owned()).collect()
}

// [spec:ars:req:build.recipe.schema/test]
#[test]
fn schemas_match_parser_and_validate_corpus() -> Result<()> {
    struct SchemaFacts {
        fields_and_tags_match: bool,
        all_fields_documented: bool,
        examples_and_corpus_valid_in_schema: bool,
    }
    fn produce() -> SchemaFacts {
        let recipe_doc = styx_tree::Document::parse(RECIPE_SCHEMA).unwrap();
        let lock_doc = styx_tree::Document::parse(LOCK_SCHEMA).unwrap();

        let fields_and_tags_match = schema_object_fields(&recipe_doc, None)
            == to_set(schema::ROOT_FIELDS)
            && schema_object_fields(&recipe_doc, Some("FilesPart"))
                == to_set(schema::FILES_PART_FIELDS)
            && schema_object_fields(&recipe_doc, Some("FetchPart"))
                == to_set(schema::FETCH_PART_FIELDS)
            && schema_object_fields(&recipe_doc, Some("RunPart"))
                == to_set(schema::RUN_PART_FIELDS)
            && schema_object_fields(&recipe_doc, Some("SystemPart"))
                == to_set(schema::SYSTEM_PART_FIELDS)
            && schema_object_fields(&recipe_doc, Some("Image")) == to_set(schema::IMAGE_FIELDS)
            && schema_object_fields(&recipe_doc, Some("Healthcheck"))
                == to_set(schema::HEALTHCHECK_FIELDS)
            && schema_enum_tags(&recipe_doc, "ArgDefault") == to_set(schema::ARG_DEFAULT_TAGS)
            && schema_enum_tags(&recipe_doc, "Part") == to_set(schema::PART_TAGS)
            && schema_enum_tags(&recipe_doc, "FetchSource") == to_set(schema::FETCH_SOURCE_TAGS)
            && schema_enum_tags(&recipe_doc, "On") == to_set(schema::ON_TAGS)
            && schema_enum_tags(&recipe_doc, "Command") == to_set(schema::COMMAND_TAGS)
            && schema_enum_tags(&recipe_doc, "Network") == to_set(schema::NETWORK_TAGS)
            && schema_enum_tags(&recipe_doc, "SourceFiles") == to_set(schema::SOURCE_FILES_TAGS)
            && schema_enum_tags(&recipe_doc, "Secret") == to_set(schema::SECRET_TAGS)
            && schema_enum_tags(&recipe_doc, "FileSource") == to_set(schema::FILE_SOURCE_TAGS)
            && schema_object_fields(&lock_doc, None) == to_set(schema::LOCK_ROOT_FIELDS)
            && schema_object_fields(&lock_doc, Some("LockedImage"))
                == to_set(schema::LOCK_IMAGE_FIELDS);

        let all_fields_documented =
            all_object_fields_documented(&recipe_doc) && all_object_fields_documented(&lock_doc);

        let recipe_schema: facet_styx::SchemaFile = facet_styx::from_str(RECIPE_SCHEMA).unwrap();
        let lock_schema: facet_styx::SchemaFile = facet_styx::from_str(LOCK_SCHEMA).unwrap();

        let mut examples_and_corpus_valid_in_schema = true;
        for text in [
            fs::read_to_string(example_path("ci.styx")).unwrap(),
            fs::read_to_string(example_path("server.styx")).unwrap(),
            fs::read_to_string(example_path("kernel.styx")).unwrap(),
            FULL_GRAMMAR_CORPUS.to_owned(),
        ] {
            let tree = styx_tree::parse(&text).unwrap();
            examples_and_corpus_valid_in_schema &=
                facet_styx::validate(&tree, &recipe_schema).is_valid();
        }
        let lock_tree =
            styx_tree::parse(&fs::read_to_string(example_path("ci.lock.styx")).unwrap()).unwrap();
        examples_and_corpus_valid_in_schema &=
            facet_styx::validate(&lock_tree, &lock_schema).is_valid();

        SchemaFacts {
            fields_and_tags_match,
            all_fields_documented,
            examples_and_corpus_valid_in_schema,
        }
    }
    fn check(
        SchemaFacts {
            fields_and_tags_match,
            all_fields_documented,
            examples_and_corpus_valid_in_schema,
        }: SchemaFacts,
    ) -> Result<()> {
        ensure!(fields_and_tags_match);
        ensure!(all_fields_documented);
        ensure!(examples_and_corpus_valid_in_schema);
        Ok(())
    }
    check(produce())
}

// [spec:ars:sem:build.recipe.include/test]
#[test]
fn includes_merge_keep_root_and_deduplicate() -> Result<()> {
    struct IncludeFacts {
        merged_part_count: usize,
        merged_arg_present: bool,
        sub_part_root_is_sub_assets: bool,
        main_part_root_is_main: bool,
        diamond_and_cycle_deduped: bool,
        included_images_refused: bool,
        duplicate_across_files_refused: bool,
    }
    fn produce() -> IncludeFacts {
        let dir = temp_dir("includes");
        fs::create_dir_all(dir.join("sub/assets")).unwrap();
        fs::create_dir_all(dir.join("shared")).unwrap();

        // Diamond + mutual include cycle: main -> sub/b.styx -> ../shared/c.styx,
        // and main -> shared/c.styx, and shared/c.styx -> ../main.styx.
        fs::write(
            dir.join("shared/c.styx"),
            r#"
include (../main.styx)
args { shared_ver 9 }
parts {
    c_part @files{
        args (shared_ver)
        files { /etc/c @text{content "{shared_ver}"} }
    }
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("sub/b.styx"),
            r#"
root assets
include (../shared/c.styx)
parts {
    b_part @files{
        files { /etc/b b.txt }
    }
}
"#,
        )
        .unwrap();
        fs::write(
            dir.join("main.styx"),
            r#"
include (sub/b.styx shared/c.styx sub/b.styx)
parts {
    a_part @files{
        files { /etc/a a.txt }
    }
}
images {
    all {
        platforms (linux/amd64)
        base @none
        add (a_part b_part c_part)
    }
}
"#,
        )
        .unwrap();
        let report = load_recipe(&dir.join("main.styx")).unwrap();

        fs::write(
            dir.join("bad_inc.styx"),
            "images { nope { platforms (linux/amd64), base @none } }\n",
        )
        .unwrap();
        fs::write(dir.join("with_bad_inc.styx"), "include (bad_inc.styx)\n").unwrap();
        let inc_img_err = load_recipe(&dir.join("with_bad_inc.styx")).unwrap_err();

        fs::write(
            dir.join("dup_main.styx"),
            "include (sub/b.styx)\nparts { b_part @files{ files { /x x } } }\n",
        )
        .unwrap();
        let dup_err = load_recipe(&dir.join("dup_main.styx")).unwrap_err();

        let sub_root = report.recipe.parts["b_part"].value.root.clone();
        let main_root = report.recipe.parts["a_part"].value.root.clone();
        let expected_sub = dir.join("sub/assets");
        let _ = fs::remove_dir_all(&dir);

        IncludeFacts {
            merged_part_count: report.recipe.parts.len(),
            merged_arg_present: report.recipe.args.contains_key("shared_ver"),
            sub_part_root_is_sub_assets: sub_root == expected_sub,
            main_part_root_is_main: main_root == dir,
            diamond_and_cycle_deduped: report.warnings.is_empty(),
            included_images_refused: inc_img_err
                .iter()
                .any(|d| d.message.contains("must not define `images`")),
            duplicate_across_files_refused: dup_err
                .iter()
                .any(|d| d.message.contains("duplicate part `b_part`")),
        }
    }
    fn check(
        IncludeFacts {
            merged_part_count,
            merged_arg_present,
            sub_part_root_is_sub_assets,
            main_part_root_is_main,
            diamond_and_cycle_deduped,
            included_images_refused,
            duplicate_across_files_refused,
        }: IncludeFacts,
    ) -> Result<()> {
        ensure!(merged_part_count == 3);
        ensure!(merged_arg_present);
        ensure!(sub_part_root_is_sub_assets);
        ensure!(main_part_root_is_main);
        ensure!(diamond_and_cycle_deduped);
        ensure!(included_images_refused);
        ensure!(duplicate_across_files_refused);
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:build.lock/test]
#[test]
fn bare_recipe_names_take_the_current_folder() -> Result<()> {
    struct Folders {
        recipe: PathBuf,
        part: PathBuf,
        lock: PathBuf,
    }
    fn produce() -> Folders {
        let path = Path::new("server.styx");
        let recipe = parse_recipe_str(
            path,
            "parts { a @files{ files { /x x } } }\nimages { i { platforms (linux/amd64), base @none, add (a) } }\n",
        )
        .unwrap()
        .recipe;
        Folders {
            part: recipe.parts["a"].value.root.clone(),
            recipe: recipe.root,
            lock: lock_path_for(path),
        }
    }
    fn check(Folders { recipe, part, lock }: Folders) -> Result<()> {
        ensure!(recipe == Path::new("."), "{recipe:?}");
        ensure!(part == Path::new("."), "{part:?}");
        ensure!(lock == Path::new("server.lock.styx"), "{lock:?}");
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:build.args/test]
#[test]
fn args_scope_required_and_buildkit_builtins() -> Result<()> {
    struct ArgsFacts {
        needs_required_fails: bool,
        unrelated_image_skips_required: bool,
        required_with_override_ok: bool,
        unlisted_arg_change_no_effect: bool,
        builtins_exact: BTreeMap<String, String>,
        override_parse_ok: bool,
    }
    fn produce() -> ArgsFacts {
        let dir = temp_dir("args");
        let recipe_path = dir.join("image.styx");
        fs::write(
            &recipe_path,
            r#"
args {
    ver 1.0
    other a
    secret_tag @required
}
parts {
    p1 @files{
        args (ver TARGETPLATFORM TARGETARCH BUILDPLATFORM BUILDARCH)
        files {
            /etc/info @text{content "{ver}:{TARGETPLATFORM}:{TARGETARCH}:{BUILDPLATFORM}:{BUILDARCH}"}
        }
    }
    p2 @files{
        args (secret_tag)
        files { /etc/tag @text{content "{secret_tag}"} }
    }
}
images {
    one {
        platforms (linux/arm64)
        base @none
        add (p1)
    }
    two {
        platforms (linux/arm64)
        base @none
        add (p2)
    }
}
"#,
        )
        .unwrap();

        let empty = BTreeMap::new();
        let needs_required_fails = check_recipe(
            &recipe_path,
            &empty,
            &["two".into()],
            &[],
            "darwin",
            "arm64",
        )
        .is_err();
        let unrelated_image_skips_required = check_recipe(
            &recipe_path,
            &empty,
            &["one".into()],
            &[],
            "darwin",
            "arm64",
        )
        .is_ok();

        let mut with_req = BTreeMap::new();
        with_req.insert("secret_tag".into(), "v9".into());
        let required_with_override_ok = check_recipe(
            &recipe_path,
            &with_req,
            &["two".into()],
            &[],
            "darwin",
            "arm64",
        )
        .is_ok();

        let report = load_recipe(&recipe_path).unwrap();
        let ctx = BuildContext::with_builder(BuildPlatform::LinuxArm64, "darwin", "arm64");
        let mut ov_a = BTreeMap::new();
        ov_a.insert("other".into(), "first".into());
        let mut ov_b = BTreeMap::new();
        ov_b.insert("other".into(), "second".into());
        let resolved_a = report.recipe.resolve_part("p1", &ctx, &ov_a).unwrap();
        let resolved_b = report.recipe.resolve_part("p1", &ctx, &ov_b).unwrap();

        let _ = fs::remove_dir_all(&dir);

        ArgsFacts {
            needs_required_fails,
            unrelated_image_skips_required,
            required_with_override_ok,
            unlisted_arg_change_no_effect: resolved_a == resolved_b,
            builtins_exact: resolved_a.args,
            override_parse_ok: parse_arg_override("FOO=bar=baz").ok()
                == Some(("FOO".into(), "bar=baz".into()))
                && parse_arg_override("NO_EQUALS").is_err(),
        }
    }
    fn check(
        ArgsFacts {
            needs_required_fails,
            unrelated_image_skips_required,
            required_with_override_ok,
            unlisted_arg_change_no_effect,
            builtins_exact,
            override_parse_ok,
        }: ArgsFacts,
    ) -> Result<()> {
        ensure!(needs_required_fails);
        ensure!(unrelated_image_skips_required);
        ensure!(required_with_override_ok);
        ensure!(unlisted_arg_change_no_effect);
        ensure!(builtins_exact.get("TARGETPLATFORM").map(String::as_str) == Some("linux/arm64"));
        ensure!(builtins_exact.get("TARGETARCH").map(String::as_str) == Some("arm64"));
        ensure!(builtins_exact.get("BUILDPLATFORM").map(String::as_str) == Some("darwin/arm64"));
        ensure!(builtins_exact.get("BUILDARCH").map(String::as_str) == Some("arm64"));
        ensure!(override_parse_ok);
        Ok(())
    }
    check(produce())
}

// [spec:ars:syn:build.placeholders/test]
#[test]
fn placeholders_expand_escape_and_preserve_scripts() -> Result<()> {
    struct PlaceholderFacts {
        unlisted_refused: bool,
        unclosed_refused: bool,
        script_untouched: bool,
        exec_expanded: bool,
        image_env_expands_arg_and_base: bool,
        brace_roundtrip_ok: bool,
    }
    fn produce() -> PlaceholderFacts {
        let unlisted = r#"
args { ver 1 }
parts {
    p @files{ files { /etc/v @text{content "{ver}"} } }
}
images { i { platforms (linux/amd64), base @none, add (p) } }
"#;
        let unlisted_refused = parse_recipe_str(Path::new("u.styx"), unlisted)
            .unwrap_err()
            .iter()
            .any(|d| d.message.contains("not listed in `args`"));

        let unclosed = r#"
args { ver 1 }
parts {
    p @files{ args (ver), files { /etc/v @text{content "bad {ver"} } }
}
images { i { platforms (linux/amd64), base @none, add (p) } }
"#;
        let unclosed_refused = parse_recipe_str(Path::new("c.styx"), unclosed)
            .unwrap_err()
            .iter()
            .any(|d| d.message.contains("unclosed"));

        let ok = r#"
args { ver 2.5 }
parts {
    s @system{
        on @image"ubuntu:24.04"
        args (ver)
        run "echo {ver} && { echo ok; }"
    }
    r @run{
        on s
        args (ver)
        run @exec(/bin/echo "v={ver}" "{{raw}}")
    }
}
images {
    i {
        platforms (linux/amd64)
        args (ver)
        base s
        add (r)
        env {
            PATH "/opt/{ver}:{PATH}:{MISSING}"
        }
    }
}
"#;
        let report = parse_recipe_str(Path::new("ok.styx"), ok).unwrap();
        let ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
        let empty = BTreeMap::new();
        let rs = report.recipe.resolve_part("s", &ctx, &empty).unwrap();
        let rr = report.recipe.resolve_part("r", &ctx, &empty).unwrap();
        let ri = report.recipe.resolve_image("i", &ctx, &empty).unwrap();

        let script_untouched = matches!(
            rs.kind,
            ResolvedPartKind::System {
                run: Some(ResolvedCommand::Script(ref s)),
                ..
            } if s == "echo {ver} && { echo ok; }"
        );
        let exec_expanded = matches!(
            rr.kind,
            ResolvedPartKind::Run {
                run: ResolvedCommand::Exec(ref argv),
                ..
            } if argv == &["/bin/echo", "v=2.5", "{raw}"]
        );

        let mut base_env = BTreeMap::new();
        base_env.insert("PATH".into(), "/usr/bin:/bin".into());
        let expanded_env = expand_image_env(&ri.env_templates[0].1, &ri.args, &base_env).unwrap();
        let image_env_expands_arg_and_base = expanded_env == "/opt/2.5:/usr/bin:/bin:";

        let mut brace_roundtrip_ok = true;
        for sample in ["", "{", "}", "{}", "{{a}}", "foo {bar} baz", "}{a}{"] {
            let escaped = sample.replace('{', "{{").replace('}', "}}");
            brace_roundtrip_ok &=
                expand_placeholders(&escaped, &empty).ok().as_deref() == Some(sample);
        }

        PlaceholderFacts {
            unlisted_refused,
            unclosed_refused,
            script_untouched,
            exec_expanded,
            image_env_expands_arg_and_base,
            brace_roundtrip_ok,
        }
    }
    fn check(
        PlaceholderFacts {
            unlisted_refused,
            unclosed_refused,
            script_untouched,
            exec_expanded,
            image_env_expands_arg_and_base,
            brace_roundtrip_ok,
        }: PlaceholderFacts,
    ) -> Result<()> {
        ensure!(unlisted_refused);
        ensure!(unclosed_refused);
        ensure!(script_untouched);
        ensure!(exec_expanded);
        ensure!(image_env_expands_arg_and_base);
        ensure!(brace_roundtrip_ok);
        Ok(())
    }
    check(produce())
}

// [spec:ars:sem:build.per-platform/test]
#[test]
fn per_platform_selects_and_filters_parts() -> Result<()> {
    struct PerPlatformFacts {
        amd64_has_x86_part: bool,
        arm64_omits_x86_part: bool,
        arm64_fetch_url: String,
        arm64_base_is_arm: bool,
        missing_per_platform_refused: bool,
        excluded_dep_refused: bool,
    }
    fn produce() -> PerPlatformFacts {
        let recipe_src = r#"
parts {
    base-amd @system{
        on @image"ubuntu:24.04"
        run "true"
        platforms (linux/amd64)
    }
    base-arm @system{
        on @image"ubuntu:24.04"
        run "true"
        platforms (linux/arm64)
    }
    dl @fetch{
        from @per-platform{
            linux/amd64 "https://example.com/amd64.tgz"
            linux/arm64 "https://example.com/arm64.tgz"
        }
        files { /opt/dl/ ** }
    }
    only-x86 @files{
        files { /opt/x86 x86 }
        platforms (linux/amd64)
    }
}
images {
    multi {
        platforms (linux/amd64 linux/arm64)
        base @per-platform{
            linux/amd64 base-amd
            linux/arm64 base-arm
        }
        add (dl only-x86)
    }
}
"#;
        let report = parse_recipe_str(Path::new("pp.styx"), recipe_src).unwrap();
        let empty = BTreeMap::new();
        let amd_ctx = BuildContext::with_builder(BuildPlatform::LinuxAmd64, "linux", "amd64");
        let arm_ctx = BuildContext::with_builder(BuildPlatform::LinuxArm64, "linux", "amd64");

        let img_amd = report
            .recipe
            .resolve_image("multi", &amd_ctx, &empty)
            .unwrap();
        let img_arm = report
            .recipe
            .resolve_image("multi", &arm_ctx, &empty)
            .unwrap();
        let dl_arm = report.recipe.resolve_part("dl", &arm_ctx, &empty).unwrap();

        let arm64_fetch_url = match dl_arm.kind {
            ResolvedPartKind::Fetch {
                from: ResolvedFetchSource::Url(u),
                ..
            } => u,
            _ => String::new(),
        };

        let missing_pp = r#"
parts {
    dl @fetch{
        from @per-platform{ linux/amd64 "https://example.com/amd64.tgz" }
        files { /opt/a a }
    }
}
images {
    i {
        platforms (linux/amd64 linux/arm64)
        base @none
        add (dl)
    }
}
"#;
        let missing_per_platform_refused = parse_recipe_str(Path::new("m.styx"), missing_pp)
            .unwrap_err()
            .iter()
            .any(|d| d.message.contains("linux/arm64"));

        let excluded_dep = r#"
parts {
    x86-tool @files{
        files { /opt/t t }
        platforms (linux/amd64)
    }
    runner @run{
        on @image"ubuntu:24.04"
        with (x86-tool)
        run "true"
    }
}
images {
    i {
        platforms (linux/amd64 linux/arm64)
        base @none
        add (runner)
    }
}
"#;
        let excluded_dep_refused = parse_recipe_str(Path::new("e.styx"), excluded_dep)
            .unwrap_err()
            .iter()
            .any(|d| d.message.contains("excludes that platform"));

        PerPlatformFacts {
            amd64_has_x86_part: img_amd.add == ["dl", "only-x86"],
            arm64_omits_x86_part: img_arm.add == ["dl"],
            arm64_fetch_url,
            arm64_base_is_arm: img_arm.base == ResolvedImageBase::Part("base-arm".into()),
            missing_per_platform_refused,
            excluded_dep_refused,
        }
    }
    fn check(
        PerPlatformFacts {
            amd64_has_x86_part,
            arm64_omits_x86_part,
            arm64_fetch_url,
            arm64_base_is_arm,
            missing_per_platform_refused,
            excluded_dep_refused,
        }: PerPlatformFacts,
    ) -> Result<()> {
        ensure!(amd64_has_x86_part);
        ensure!(arm64_omits_x86_part);
        ensure!(arm64_fetch_url == "https://example.com/arm64.tgz");
        ensure!(arm64_base_is_arm);
        ensure!(missing_per_platform_refused);
        ensure!(excluded_dep_refused);
        Ok(())
    }
    check(produce())
}
