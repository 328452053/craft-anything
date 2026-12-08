//! `changes`: notes on changes people will notice (`docs/changes/`, explained in its README).
//!
//! - `changes` prints the "Changes you'll notice" section gathered from the fragments, for the top
//!   of a release's notes.
//! - `changes --check <base>` fails when the change since `<base>` changes a default in
//!   [`WATCHED`] and adds or edits no fragment. It compares the defaults of each file at `<base>`
//!   and in the working tree: the fields of `impl Default` bodies, `fn default*` functions, the
//!   `#[default]` variant of an enum, `#[serde(default)]` on a field, and the constants those
//!   use. A value that changes counts; a new or removed one doesn't.
//! - `changes --clear` deletes the fragments once a release has shipped them.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use quote::ToTokens;

pub const DIR: &str = "docs/changes";
/// The files whose defaults people notice: app settings and the project manifest (`craft.json`).
const WATCHED: &[&str] = &["crates/engine/src/settings.rs", "crates/engine/src/workspace.rs"];
const PARTS: &[&str] = &["What changed:", "Why:", "How to change it back:"];

/// A fragment: its title and the text under the title.
struct Fragment {
    title: String,
    body: String,
}

pub fn run(root: &Path, args: &[String]) -> bool {
    match args.first().map(String::as_str) {
        None => match read_fragments(root) {
            Ok(fragments) => {
                print!("{}", gather(&fragments));
                true
            }
            Err(e) => {
                eprintln!("changes: {e}");
                false
            }
        },
        Some("--check") => match args.get(1) {
            Some(base) => check(root, base),
            None => {
                eprintln!("usage: cargo xtask changes --check <base-ref>");
                false
            }
        },
        Some("--clear") => clear(root),
        Some(other) => {
            eprintln!("changes: unknown option {other:?}; usage: cargo xtask changes [--check <base-ref> | --clear]");
            false
        }
    }
}

/// The fragment files, by name: every `.md` in [`DIR`] but its README.
fn fragment_names(root: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(root.join(DIR))
        .map(|entries| entries.flatten().filter_map(|e| e.file_name().to_str().map(str::to_string)).collect())
        .unwrap_or_default();
    names.retain(|n| is_fragment(n));
    names.sort();
    names
}

fn is_fragment(name: &str) -> bool {
    name.ends_with(".md") && !name.eq_ignore_ascii_case("README.md")
}

fn read_fragments(root: &Path) -> Result<Vec<Fragment>, String> {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    for name in fragment_names(root) {
        let text = std::fs::read_to_string(root.join(DIR).join(&name)).map_err(|e| format!("can't read {DIR}/{name}: {e}"))?;
        match parse(&text) {
            Ok(f) => out.push(f),
            Err(e) => problems.push(format!("{DIR}/{name}: {e}")),
        }
    }
    if problems.is_empty() { Ok(out) } else { Err(problems.join("\n")) }
}

/// A fragment's `# Title` line, then the three parts in [`PARTS`].
fn parse(text: &str) -> Result<Fragment, String> {
    let mut lines = text.lines().skip_while(|l| l.trim().is_empty());
    let title = lines.next().and_then(|l| l.strip_prefix("# ")).map(str::trim).filter(|t| !t.is_empty());
    let Some(title) = title else {
        return Err("the first line must be a title (`# What people will notice`)".into());
    };
    let body = lines.collect::<Vec<_>>().join("\n").trim().to_string();
    let missing: Vec<&str> = PARTS.iter().copied().filter(|p| !body.lines().any(|l| l.trim_start().starts_with(p))).collect();
    if !missing.is_empty() {
        return Err(format!("missing {} (see {DIR}/README.md)", missing.join(", ")));
    }
    Ok(Fragment { title: title.to_string(), body })
}

/// The release-notes section, fragments in file-name order.
fn gather(fragments: &[Fragment]) -> String {
    let mut out = String::from("## Changes you'll notice\n\n");
    if fragments.is_empty() {
        out.push_str("None in this release.\n");
    }
    for f in fragments {
        out.push_str(&format!("### {}\n\n{}\n\n", f.title, f.body));
    }
    out.truncate(out.trim_end().len());
    out.push('\n');
    out
}

fn clear(root: &Path) -> bool {
    let mut ok = true;
    for name in fragment_names(root) {
        match std::fs::remove_file(root.join(DIR).join(&name)) {
            Ok(()) => eprintln!("changes: removed {DIR}/{name}"),
            Err(e) => {
                eprintln!("changes: can't remove {DIR}/{name}: {e}");
                ok = false;
            }
        }
    }
    ok
}

/// The check as `cargo xtask ci` runs it: on a pull request only, against the commit the pull
/// request is merged into (the first parent of the merge commit CI checks out, fetched if the
/// checkout is shallow; else the tip of the target branch). The parents come from the raw commit
/// object: a shallow checkout's log shows the commit with none.
pub fn ci(root: &Path) -> bool {
    if std::env::var("GITHUB_EVENT_NAME").as_deref() != Ok("pull_request") {
        println!("changes: not a pull request, so no base to compare with (run `cargo xtask changes --check origin/main` by hand)");
        return true;
    }
    let base = git(root, &["cat-file", "-p", "HEAD"]).and_then(|commit| {
        let parents: Vec<&str> = commit.lines().take_while(|l| !l.is_empty()).filter_map(|l| l.strip_prefix("parent ")).collect();
        if let [first, _] = parents.as_slice() {
            if git(root, &["cat-file", "-e", &format!("{first}^{{commit}}")]).is_err() {
                git(root, &["fetch", "--no-tags", "--depth=1", "origin", first])?;
            }
            return Ok(first.to_string());
        }
        let branch = std::env::var("GITHUB_BASE_REF").map_err(|_| "GITHUB_BASE_REF isn't set".to_string())?;
        git(root, &["fetch", "--no-tags", "--depth=1", "origin", &branch])?;
        Ok("FETCH_HEAD".to_string())
    });
    match base {
        Ok(base) => check(root, &base),
        Err(e) => {
            eprintln!("changes: can't find the commit this pull request is merged into: {e}");
            false
        }
    }
}

fn git(root: &Path, args: &[&str]) -> Result<String, String> {
    match Command::new("git").args(args).current_dir(root).output() {
        Ok(o) if o.status.success() => Ok(String::from_utf8_lossy(&o.stdout).into_owned()),
        Ok(o) => Err(format!("git {} failed: {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim())),
        Err(e) => Err(format!("can't run git: {e}")),
    }
}

fn check(root: &Path, base: &str) -> bool {
    match check_against(root, base) {
        Ok(msg) => {
            println!("changes: {msg}");
            true
        }
        Err(e) => {
            eprintln!("changes: {e}");
            false
        }
    }
}

fn check_against(root: &Path, base: &str) -> Result<String, String> {
    // Files changed since `base` in the working tree, and new files git doesn't know yet.
    let mut changed: BTreeSet<String> = git(root, &["diff", "--name-only", "--diff-filter=d", base, "--"])?.lines().map(str::to_string).collect();
    changed.extend(git(root, &["ls-files", "--others", "--exclude-standard", "--", DIR])?.lines().map(str::to_string));
    let mut defaults = Vec::new();
    for path in WATCHED.iter().copied().filter(|p| changed.contains(*p)) {
        // A file that is new since `base` has no defaults to change.
        let old = git(root, &["show", &format!("{base}:{path}")]).unwrap_or_default();
        let new = std::fs::read_to_string(root.join(path)).map_err(|e| format!("can't read {path}: {e}"))?;
        defaults.extend(changed_defaults(&old, &new).into_iter().map(|d| format!("{path}: {d}")));
    }
    let changed: Vec<&str> = changed.iter().map(String::as_str).collect();
    verdict(&defaults, &changed)?;
    read_fragments(root)?;
    Ok(if defaults.is_empty() { "no default changed".into() } else { "a default changed and a note says so".into() })
}

/// Fails when `defaults` (the defaults that changed) is not empty and `changed` (the files the
/// change adds or edits) has no fragment.
fn verdict(defaults: &[String], changed: &[&str]) -> Result<(), String> {
    let has_fragment = changed.iter().any(|p| p.strip_prefix(DIR).and_then(|r| r.strip_prefix('/')).is_some_and(|n| !n.contains('/') && is_fragment(n)));
    if defaults.is_empty() || has_fragment {
        return Ok(());
    }
    Err(format!(
        "this change changes a default people will notice, and adds no note in {DIR}/:\n  {}\n\
         Add {DIR}/<your-branch-name>.md saying what changed, why, and how to change it back \
         (see {DIR}/README.md). This check compares the values in `impl Default` bodies, \
         `fn default*` functions, `#[default]` enum variants, `#[serde(default)]` fields and \
         the constants they use, in {}.",
        defaults.join("\n  "),
        WATCHED.join(" and ")
    ))
}

/// The names of the defaults whose value differs between `old` and `new` (Rust sources). A file
/// that doesn't parse gives no defaults, so only the other side's are seen (and none count).
fn changed_defaults(old: &str, new: &str) -> Vec<String> {
    let (old, new) = (defaults(old), defaults(new));
    old.iter().filter(|(k, v)| new.get(*k).is_some_and(|n| n != *v)).map(|(k, _)| k.clone()).collect()
}

/// Every default in a Rust source, by name, as its tokens (so comments and layout don't count).
fn defaults(src: &str) -> BTreeMap<String, String> {
    let Ok(file) = syn::parse_file(src) else { return BTreeMap::new() };
    let mut out = BTreeMap::new();
    let mut consts = BTreeMap::new();
    for item in &file.items {
        match item {
            syn::Item::Impl(imp) => {
                let ty = imp.self_ty.to_token_stream().to_string();
                let is_default = imp.trait_.as_ref().is_some_and(|(_, p, _)| p.segments.last().is_some_and(|s| s.ident == "Default"));
                for it in &imp.items {
                    let syn::ImplItem::Fn(f) = it else { continue };
                    let name = f.sig.ident.to_string();
                    if is_default && name == "default" {
                        default_body(&format!("{ty}::default()"), &f.block, &mut out);
                    } else if name.starts_with("default") {
                        out.insert(format!("{ty}::{name}"), f.block.to_token_stream().to_string());
                    }
                }
            }
            syn::Item::Fn(f) if f.sig.ident.to_string().starts_with("default") => {
                out.insert(format!("fn {}", f.sig.ident), f.block.to_token_stream().to_string());
            }
            syn::Item::Enum(e) => {
                if let Some(v) = e.variants.iter().find(|v| v.attrs.iter().any(|a| a.path().is_ident("default"))) {
                    out.insert(format!("enum {} default variant", e.ident), v.ident.to_string());
                }
            }
            syn::Item::Struct(s) => {
                for field in &s.fields {
                    let Some(name) = &field.ident else { continue };
                    if let Some(default) = serde_default(&field.attrs) {
                        out.insert(format!("{}.{name} serde default", s.ident), default);
                    }
                }
            }
            syn::Item::Const(c) => {
                consts.insert(c.ident.to_string(), c.expr.to_token_stream().to_string());
            }
            _ => {}
        }
    }
    // The constants a default uses, and the ones those use (by name).
    let words = |v: &str| v.split(|c: char| !(c.is_alphanumeric() || c == '_')).map(str::to_string).collect::<Vec<_>>();
    let mut todo: Vec<String> = out.values().flat_map(|v| words(v)).collect();
    let mut seen = BTreeSet::new();
    while let Some(word) = todo.pop() {
        if seen.insert(word.clone())
            && let Some(value) = consts.get(&word)
        {
            todo.extend(words(value));
            out.insert(format!("const {word}"), value.clone());
        }
    }
    out
}

/// What a field's `#[serde(default)]` fills it with when missing: the function a
/// `default = "..."` names, or the field type's own default for a bare `default`.
fn serde_default(attrs: &[syn::Attribute]) -> Option<String> {
    let mut found = None;
    for attr in attrs.iter().filter(|a| a.path().is_ident("serde")) {
        let _ = attr.parse_nested_meta(|meta| {
            if meta.input.peek(syn::Token![=]) {
                let value: syn::Expr = meta.value()?.parse()?;
                if meta.path.is_ident("default") {
                    found = Some(value.to_token_stream().to_string());
                }
            } else if meta.input.peek(syn::token::Paren) {
                meta.parse_nested_meta(|inner| {
                    if inner.input.peek(syn::Token![=]) {
                        inner.value()?.parse::<syn::Expr>()?;
                    }
                    Ok(())
                })?;
            } else if meta.path.is_ident("default") {
                found = Some("the type's own default".to_string());
            }
            Ok(())
        });
    }
    found
}

/// An `impl Default` body: one entry per field when it ends in a struct literal (so a new field
/// isn't a changed default), plus one for the statements before it (none is a value too); else the
/// whole body.
fn default_body(key: &str, block: &syn::Block, out: &mut BTreeMap<String, String>) {
    if let [setup @ .., syn::Stmt::Expr(syn::Expr::Struct(lit), None)] = block.stmts.as_slice() {
        // Recorded even when empty, so adding or removing setup counts as a change.
        out.insert(format!("{key} setup"), setup.iter().map(|s| s.to_token_stream().to_string()).collect::<Vec<_>>().join(" "));
        for field in &lit.fields {
            let member = field.member.to_token_stream().to_string();
            out.insert(format!("{key}.{member}"), field.expr.to_token_stream().to_string());
        }
        if let Some(rest) = &lit.rest {
            out.insert(format!("{key}.."), rest.to_token_stream().to_string());
        }
    } else {
        out.insert(key.to_string(), block.to_token_stream().to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r#"
        const BASE: f64 = 5.0;
        pub const BUDGET: f64 = BASE;
        fn default_budget() -> f64 { BUDGET }
        struct Manifest { #[serde(default, skip_serializing_if = "is_zero")] budget: f64 }
        impl Default for Build {
            fn default() -> Self { Build { rounds: 6, widths: vec![1440, 768] } }
        }
    "#;

    #[test]
    fn a_changed_value_counts_but_a_new_field_or_a_comment_does_not() {
        let new_field = OLD.replace("widths: vec![1440, 768] }", "widths: vec![1440, 768], parallel: 2 }").replace(
            "6,",
            "6, // rounds
",
        );
        assert!(defaults(&new_field).contains_key("Build::default().parallel"));
        assert!(changed_defaults(OLD, &new_field).is_empty());
        let rounds = OLD.replace("rounds: 6", "rounds: 8");
        assert_eq!(changed_defaults(OLD, &rounds), vec!["Build::default().rounds".to_string()]);
        // ... also when the body first works it out.
        let worked_out = OLD.replace("Self { Build { rounds: 6,", "Self { let rounds = 8; Build { rounds,");
        assert!(changed_defaults(OLD, &worked_out).contains(&"Build::default().rounds".to_string()));
        let setup = OLD.replace("Self { Build {", "Self { let widths = 2; Build {");
        assert_eq!(changed_defaults(OLD, &setup), vec!["Build::default() setup".to_string()]);
        // A constant a default reads is a default too, as is one that constant reads.
        let budget = OLD.replace("5.0", "10.0");
        assert_eq!(changed_defaults(OLD, &budget), vec!["const BASE".to_string()]);
        // A missing field filled by a named function instead of its type's own default.
        let named = OLD.replace("serde(default,", "serde(default = \"default_budget\",");
        assert_eq!(changed_defaults(OLD, &named), vec!["Manifest.budget serde default".to_string()]);
    }

    #[test]
    fn a_changed_default_needs_a_fragment() {
        let changed = vec!["crates/engine/src/settings.rs: Build::default().rounds".to_string()];
        assert!(verdict(&changed, &["crates/engine/src/settings.rs"]).is_err());
        assert!(verdict(&changed, &["crates/engine/src/settings.rs", "docs/changes/README.md"]).is_err());
        assert!(verdict(&changed, &["crates/engine/src/settings.rs", "docs/changes/r5-3-limits.md"]).is_ok());
        assert!(verdict(&[], &["crates/engine/src/settings.rs"]).is_ok());
    }

    #[test]
    fn gathers_fragments_under_one_heading_in_order() {
        let a = parse("# Builds stop after 2 hours\n\nWhat changed: x\nWhy: y\nHow to change it back: z\nPR: #1\n").unwrap();
        let b = parse("# Bigger budget\n\nWhat changed: x\nWhy: y\nHow to change it back: z\n").unwrap();
        let out = gather(&[a, b]);
        assert!(out.starts_with("## Changes you'll notice\n"));
        let (first, second) = (out.find("### Builds stop after 2 hours").unwrap(), out.find("### Bigger budget").unwrap());
        assert!(first < second && out.contains("PR: #1"));
        assert!(parse("# No parts\n\nWhat changed: x\n").is_err());
    }
}
