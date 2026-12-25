//! Compiled-binary checks for `arsonist build check`, `arsonist build schema`,
//! and zero-execution `styx-embed` schema extraction.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Result, ensure};
use arsonist::build::model::DEFAULT_RECIPE_FILE;
use arsonist::build::schema::{LOCK_SCHEMA, RECIPE_SCHEMA, SchemaKind, schema_text};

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
