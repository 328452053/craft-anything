//! Saved evidence grouped by what it shows (functions, strings, imports, the call graph,
//! decompiled code), so a person can browse what a study already found without running any
//! analysis again. Reads only the session's ledger (which holds the open project's records).

use crate::tool::{Ctx, Effects, Requires, ToolOutput, ToolSpec, Toolset, parse_params, schema_of};
use craft_anything_evidence::{Evidence, ToolError};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const GROUPS_TOOL: &str = "core_evidence_groups_list";

/// A kind of saved evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    #[default]
    Functions,
    Strings,
    Imports,
    CallGraph,
    Decompiled,
    Other,
}

/// Which tools' records go in which group. A tool not listed is in [`Group::Other`].
pub const GROUPS: &[(Group, &str, &[&str])] = &[
    (
        Group::Functions,
        "Functions",
        &["native_functions_list", "native_functions_search", "native_function_find", "native_function_show", "native_function_study"],
    ),
    (Group::Strings, "Strings", &["native_strings_browse", "native_strings_find"]),
    (Group::Imports, "Imports / Exports", &["native_named_addresses_list", "native_library_calls_list", "native_api_show"]),
    (
        Group::CallGraph,
        "Call graph",
        &["native_call_graph_show", "native_function_callers_list", "native_function_callees_list", "native_call_path_find", "native_xrefs_list"],
    ),
    (Group::Decompiled, "Decompiled", &["native_function_pseudocode", "native_functions_decompile", "native_function_disassemble"]),
    (Group::Other, "Other", &[]),
];

impl Group {
    pub const ALL: [Group; 6] = [Group::Functions, Group::Strings, Group::Imports, Group::CallGraph, Group::Decompiled, Group::Other];

    /// The group a tool's records belong to.
    pub fn of(operation: &str) -> Group {
        GROUPS.iter().find(|(_, _, ops)| ops.contains(&operation)).map(|(g, _, _)| *g).unwrap_or(Group::Other)
    }

    pub fn title(self) -> &'static str {
        GROUPS.iter().find(|(g, _, _)| *g == self).map(|(_, t, _)| *t).unwrap_or("Other")
    }

    pub fn id(self) -> &'static str {
        match self {
            Group::Functions => "functions",
            Group::Strings => "strings",
            Group::Imports => "imports",
            Group::CallGraph => "call_graph",
            Group::Decompiled => "decompiled",
            Group::Other => "other",
        }
    }
}

const MAX_LIMIT: usize = 500;

fn default_limit() -> usize {
    100
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GroupsParams {
    /// The group whose records to list (default: functions).
    #[serde(default)]
    pub group: Group,
    #[serde(default)]
    pub offset: usize,
    /// At most 500.
    #[serde(default = "default_limit")]
    pub limit: usize,
}

pub fn specs() -> Vec<ToolSpec> {
    vec![ToolSpec {
        id: GROUPS_TOOL,
        title: "Saved findings by kind",
        summary: "Saved evidence grouped by what it shows (functions, strings, imports, call_graph, decompiled, other), with a count per group and a page of one group's records. Runs no analysis; page a record's rows with core_evidence_browse.",
        beginner: "Browse what was already found, sorted into functions, strings, imports and more.",
        toolset: Toolset::Core,
        effects: Effects::READ_ONLY,
        requires: Requires::Nothing,
        input_schema: schema_of::<GroupsParams>,
        run: core_evidence_groups_list,
    }]
}

fn record_view(e: &Evidence) -> Value {
    json!({
        "evidence_id": e.id,
        "operation": e.operation,
        "summary": e.summary,
        "confidence": e.confidence,
        "engine": e.environment.engine,
        "clean_room": e.environment.clean_room,
        "subject": e.subject.name,
        "carries_target_content": e.carries_target_content,
        "lists": craft_anything_evidence::result_lists(&e.result),
    })
}

fn core_evidence_groups_list(ctx: &mut Ctx<'_>, params: Value) -> Result<ToolOutput, ToolError> {
    let p: GroupsParams = parse_params(params)?;
    let limit = p.limit.clamp(1, MAX_LIMIT);
    let mut counts = [0usize; Group::ALL.len()];
    let mut total = 0usize;
    let mut records = Vec::new();
    for e in ctx.session.ledger() {
        let g = Group::of(&e.operation);
        if let Some(i) = Group::ALL.iter().position(|x| *x == g)
            && let Some(c) = counts.get_mut(i)
        {
            *c = c.saturating_add(1);
        }
        if g == p.group {
            if total >= p.offset && records.len() < limit {
                records.push(record_view(e));
            }
            total = total.saturating_add(1);
        }
    }
    let groups: Vec<Value> = Group::ALL.iter().zip(counts.iter()).map(|(g, n)| json!({"group": g.id(), "title": g.title(), "count": n})).collect();
    let shown = records.len();
    Ok(ToolOutput::Value(json!({
        "groups": groups,
        "group": p.group.id(),
        "records": records,
        "total": total,
        "offset": p.offset,
        "limit": limit,
        "more": p.offset.saturating_add(shown) < total,
        "not_loaded": ctx.session.unloaded_evidence(),
    })))
}

/// What a chat about one saved item carries for the AI: which record it's in and how to read
/// more of it, so the AI can run further tools on that part. `item` is a row of the record (a
/// function, a string…), when the person picked one.
pub fn attachment_text(evidence_id: &str, operation: &str, item: Option<&str>) -> String {
    let what = match item {
        Some(i) if !i.is_empty() => format!("{i} in saved evidence {evidence_id} (from {operation})"),
        _ => format!("saved evidence {evidence_id} (from {operation})"),
    };
    format!("Attached: {what}. Read it with core_evidence_browse (source kind saved, this evidence_id) before running other tools on it.")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallOptions, Caller, Engine};
    use craft_anything_evidence::{Environment, EvidenceBuilder, Subject};

    fn ev(op: &str, n: i64) -> Evidence {
        EvidenceBuilder::new(op, Subject::default(), Environment::builtin(false))
            .result(json!({"functions": [{"name": "main", "address": n}]}))
            .build()
            .unwrap()
    }

    #[test]
    fn saved_records_are_grouped_by_what_they_show() {
        let mut s = crate::testing::session();
        for e in [ev("native_functions_list", 1), ev("native_function_pseudocode", 2), ev("native_function_pseudocode", 3), ev("core_target_triage", 4)] {
            s.record(e).unwrap();
        }
        let e = Engine::new(s);
        let r = e.call(GROUPS_TOOL, json!({"group": "decompiled"}), CallOptions::new(Caller::Ui)).unwrap().to_json();
        let r = &r["result"];
        assert_eq!(r["total"], 2);
        assert_eq!(r["records"].as_array().map(Vec::len), Some(2));
        assert!(r["records"].as_array().unwrap().iter().all(|x| x["operation"] == "native_function_pseudocode"));
        let count = |g: &str| r["groups"].as_array().unwrap().iter().find(|x| x["group"] == g).unwrap()["count"].clone();
        assert_eq!(count("functions"), 1);
        assert_eq!(count("decompiled"), 2);
        assert_eq!(count("other"), 1);
        assert_eq!(count("strings"), 0);
        // Paged: the second page of one.
        let r = e.call(GROUPS_TOOL, json!({"group": "decompiled", "offset": 1, "limit": 1}), CallOptions::new(Caller::Ui)).unwrap().to_json();
        assert_eq!(r["result"]["records"].as_array().map(Vec::len), Some(1));
        assert_eq!(r["result"]["more"], false);
    }

    #[test]
    fn it_runs_in_clean_room_and_with_nothing_open() {
        let mut s = crate::testing::session();
        s.settings.deep_mode = false;
        let e = Engine::new(s);
        let r = e.call(GROUPS_TOOL, json!({}), CallOptions::new(Caller::Ui)).unwrap().to_json();
        assert_eq!(r["result"]["total"], 0);
        assert_eq!(r["result"]["group"], "functions");
    }

    #[test]
    fn an_attachment_names_the_record_and_the_item() {
        let t = attachment_text("ev_1", "native_functions_list", Some("main 0x1000"));
        assert!(t.contains("main 0x1000") && t.contains("ev_1") && t.contains("native_functions_list") && t.contains("core_evidence_browse"));
        assert!(!attachment_text("ev_1", "x", None).contains(" in saved"));
    }
}
