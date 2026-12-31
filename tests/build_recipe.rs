//! Compiled-binary checks for `arsonist build check`, `arsonist build schema`,
//! and zero-execution `styx-embed` schema extraction.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Result, ensure};
use arsonist_build::model::DEFAULT_RECIPE_FILE;
use arsonist_build::schema::{LOCK_SCHEMA, RECIPE_SCHEMA, SchemaKind, schema_text};

// [spec:ars:req:build.recipe.schema/test]
// [spec:ars:syn:build.recipe.syntax/test]
#[test]
fn binary_checks_default_recipe_and_embeds_schemas() -> Result<()> {
    struct BinaryFacts {
        cli_default_check_ok: bool,
        cli_prints_recipe: bool,
        cli_prints_lock: bool,
        embedded_contains_recipe: bool,
        embedded_contains_lock: bool,
    }
    fn produce() -> BinaryFacts {
        let bin = Path::new(env!("CARGO_BIN_EXE_arsonist"));

        let dir = std::env::temp_dir().join(format!(
            "arsonist-build-cli-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(DEFAULT_RECIPE_FILE),
            "parts { a @files{ files { /x x } } }\nimages { i { platforms (linux/amd64), base @none, add (a) } }\n",
        )
        .unwrap();
        let out_check = Command::new(bin)
            .current_dir(&dir)
            .args(["build", "check"])
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&dir);

        let out_default = Command::new(bin)
            .args(["build", "schema"])
            .output()
            .unwrap();
        let out_lock = Command::new(bin)
            .args(["build", "schema", "lock"])
            .output()
            .unwrap();
        let extracted = styx_embed::extract_schemas_from_file(bin).unwrap();

        BinaryFacts {
            cli_default_check_ok: out_check.status.success(),
            cli_prints_recipe: out_default.status.success()
                && out_default.stdout == schema_text(SchemaKind::Recipe).as_bytes(),
            cli_prints_lock: out_lock.status.success()
                && out_lock.stdout == schema_text(SchemaKind::Lock).as_bytes(),
            embedded_contains_recipe: extracted.iter().any(|s| s == RECIPE_SCHEMA),
            embedded_contains_lock: extracted.iter().any(|s| s == LOCK_SCHEMA),
        }
    }
    fn check(
        BinaryFacts {
            cli_default_check_ok,
            cli_prints_recipe,
            cli_prints_lock,
            embedded_contains_recipe,
            embedded_contains_lock,
        }: BinaryFacts,
    ) -> Result<()> {
        ensure!(cli_default_check_ok);
        ensure!(cli_prints_recipe);
        ensure!(cli_prints_lock);
        ensure!(embedded_contains_recipe);
        ensure!(embedded_contains_lock);
        Ok(())
    }
    check(produce())
}

// [spec:ars:req:build.source/test]
// [spec:ars:sem:build.recipe.include/test]
#[test]
fn recipes_build_alike_from_any_folder() -> Result<()> {
    struct Plans {
        elsewhere: String,
        own_folder: String,
        folder_above: String,
        without_ignored_file: String,
    }
    fn produce() -> Result<Plans> {
        let checkout = std::env::temp_dir().join(format!(
            "arsonist-build-folder-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&checkout);
        let folder = checkout.join("app");
        fs::create_dir_all(&folder)?;
        let init = Command::new("git")
            .args(["init", "-q"])
            .arg(&checkout)
            .status()?;
        ensure!(init.success());
        fs::write(checkout.join(".gitignore"), "*.log\n")?;
        fs::write(folder.join("app.conf"), "conf\n")?;
        fs::write(folder.join("app.log"), "log\n")?;
        fs::write(
            folder.join("parts.styx"),
            "parts { shared @files{ files { /shared/ (app.*) } } }\n",
        )?;
        fs::write(
            folder.join("server.styx"),
            "include (parts.styx)\nparts { app @files{ files { /app/ (app.*) } } }\nimages { i { platforms (linux/amd64), base @none, add (app shared) } }\n",
        )?;
        let plan = |dir: &Path, recipe: &Path| -> Result<String> {
            let out = Command::new(env!("CARGO_BIN_EXE_arsonist"))
                .current_dir(dir)
                .env("XDG_CACHE_HOME", checkout.join("cache"))
                .args(["build", "--plan"])
                .arg(recipe)
                .output()?;
            ensure!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            Ok(String::from_utf8(out.stdout)?)
        };
        let elsewhere = plan(&std::env::temp_dir(), &folder.join("server.styx"))?;
        let own_folder = plan(&folder, Path::new("server.styx"))?;
        let folder_above = plan(&checkout, Path::new("app/server.styx"))?;
        fs::remove_file(folder.join("app.log"))?;
        let without_ignored_file = plan(&folder, Path::new("server.styx"))?;
        let _ = fs::remove_dir_all(&checkout);
        Ok(Plans {
            elsewhere,
            own_folder,
            folder_above,
            without_ignored_file,
        })
    }
    fn check(plans: Result<Plans>) -> Result<()> {
        let Plans {
            elsewhere,
            own_folder,
            folder_above,
            without_ignored_file,
        } = plans?;
        ensure!(elsewhere.contains("app (linux/amd64)"), "{elsewhere}");
        ensure!(own_folder == elsewhere, "{own_folder}");
        ensure!(folder_above == elsewhere, "{folder_above}");
        ensure!(without_ignored_file == elsewhere, "{without_ignored_file}");
        Ok(())
    }
    check(produce())
}
