//! The backend API a network capture observed, written as one OpenAPI 3.1 document per host.
//!
//! The input is what `web_har::inspect_har` already built: per-request method, host, path
//! template, query parameter names, status and JSON outlines (types only, redacted). Nothing here
//! reads a body value, so nothing a person typed can reach the output.
//!
//! Every operation is one method on one path template. A field is `required` only when it
//! appeared in every sample of that operation, and every operation and field keeps how many
//! samples it was seen in (`x-observed-samples`), so a reader can tell a rule from a single
//! observation. Fields inside arrays are never `required`: the outline merges array elements, so
//! per-element presence is unknown.

use crate::web_har::{HarOptions, Redactor, decode_query_name, inspect_har, path_template, split_url};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

/// HTTP methods an OpenAPI path item can hold.
const METHODS: &[&str] = &["get", "put", "post", "delete", "options", "head", "patch", "trace"];

/// Read a HAR capture and write its API surface as OpenAPI documents.
pub fn export_openapi(bytes: &[u8], hidden_values: &[String], literal_segments: &[String], max_entries: usize) -> Result<Value, String> {
    let max_entries = max_entries.max(1);
    let opts = HarOptions { hidden_values: hidden_values.to_vec(), limit: max_entries, max_entries, ..Default::default() };
    // A listed word is dropped, never written, and only counted when it matches a hidden value.
    // The decision compares canonical forms (see `canonical`), so it does not depend on which
    // spelling the caller chose; the redactor's spellings are checked as well.
    let red = Redactor::new(hidden_values);
    let hidden: Vec<Option<String>> = hidden_values.iter().filter(|h| !h.is_empty()).map(|h| canonical(h)).collect();
    // A hidden value whose decoding never settles cannot be compared, so no literal is applied.
    let hidden_unsettled = hidden.iter().any(Option::is_none);
    let hidden: Vec<String> = hidden.into_iter().flatten().filter(|h| !h.is_empty()).collect();
    let (applied, rejected): (Vec<&String>, Vec<&String>) = literal_segments.iter().filter(|w| !w.is_empty()).partition(|w| {
        if hidden_unsettled {
            return false;
        }
        // A word whose decoding never settles may hide anything: it is rejected.
        let Some(word) = canonical(w) else { return false };
        let part_of_hidden = !word.is_empty() && hidden.iter().any(|h| h.contains(&word) || word.contains(h.as_str()));
        !red.contains(w) && !part_of_hidden
    });
    let applied: Vec<String> = applied.into_iter().cloned().collect();
    let mut result = documents_from_inspection(&inspect_har(bytes, &opts)?, &applied);
    if let Some(o) = result.as_object_mut() {
        o.insert("literal_segments".into(), json!({"applied": applied, "rejected_as_hidden_values": rejected.len()}));
    }
    Ok(result)
}

/// How many rounds of percent-decoding `canonical` tries.
const DECODE_ROUNDS: usize = 16;

/// The comparison form of a word: percent-decoded until it stops changing (so double encoding
/// is undone; `+` counts as a space), lower-cased with Unicode rules, and trimmed. `None` when
/// the word is still changing after `DECODE_ROUNDS` rounds: its real content is unknown.
fn canonical(word: &str) -> Option<String> {
    let mut current = word.to_string();
    for _ in 0..DECODE_ROUNDS {
        let next = decode_query_name(&current);
        if next == current {
            break;
        }
        current = next;
    }
    (decode_query_name(&current) == current).then(|| current.to_lowercase().trim().to_string())
}

/// Build the documents from an `inspect_har` result that holds every entry.
pub fn documents_from_inspection(inspection: &Value, literal_segments: &[String]) -> Value {
    let mut hosts: BTreeMap<String, HostAcc> = BTreeMap::new();
    let mut skipped_method = 0u64;
    let mut skipped_host = 0u64;
    let entries = inspection.get("entries").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default();
    for e in entries {
        let method = str_of(e, "method").to_ascii_lowercase();
        let host = str_of(e, "host");
        if !METHODS.contains(&method.as_str()) {
            skipped_method += 1;
            continue;
        }
        if host.is_empty() {
            skipped_host += 1;
            continue;
        }
        let acc = hosts.entry(host.to_string()).or_default();
        if acc.scheme.is_empty() {
            acc.scheme = str_of(e, "url").split("://").next().filter(|s| str_of(e, "url").contains("://") && !s.is_empty()).unwrap_or("").to_string();
        }
        let (_, _, raw_path, _, _) = split_url(str_of(e, "url"));
        let (mut path, mut params) = openapi_path(&raw_path, literal_segments);
        let shape = |p: &str| p.split('/').map(|s| if s.starts_with('{') && s.ends_with('}') { "{}" } else { s }).collect::<Vec<_>>().join("/");
        if let Some(existing) = acc.path_shapes.get(&shape(&path)) {
            path = existing.clone();
            for (param, name) in params.iter_mut().zip(path.split('/').filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))) {
                param["name"] = json!(name);
            }
        } else {
            acc.path_shapes.insert(shape(&path), path.clone());
        }
        let op = acc.ops.entry((path, method)).or_default();
        if op.path_params.is_empty() {
            op.path_params = params;
        } else {
            for (old, new) in op.path_params.iter_mut().zip(params) {
                if old["schema"] != new["schema"] {
                    let schema = &mut old["schema"];
                    if let Some(variants) = schema.get_mut("anyOf").and_then(Value::as_array_mut) {
                        if !variants.contains(&new["schema"]) {
                            variants.push(new["schema"].clone());
                        }
                    } else {
                        *schema = json!({"anyOf": [schema.clone(), new["schema"].clone()]});
                    }
                }
            }
        }
        op.add(e);
    }
    let documents: Vec<Value> = hosts.iter().map(|(host, acc)| acc.document(host)).collect();
    json!({
        "documents": documents,
        "entries_read": entries.len(),
        "entries_skipped": {"unsupported_method": skipped_method, "no_host": skipped_host},
        "truncated": inspection.get("truncated").cloned().unwrap_or(Value::Null),
    })
}

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

#[derive(Default)]
struct HostAcc {
    scheme: String,
    ops: BTreeMap<(String, String), OpAcc>,
    path_shapes: BTreeMap<String, String>,
}

impl HostAcc {
    fn document(&self, host: &str) -> Value {
        let mut paths: Map<String, Value> = Map::new();
        let mut samples = 0u64;
        let mut ids: BTreeSet<String> = BTreeSet::new();
        for ((path, method), op) in &self.ops {
            samples += op.samples;
            let item = paths.entry(path.clone()).or_insert_with(|| json!({}));
            if let Some(item) = item.as_object_mut() {
                let mut operation = op.operation(&op.path_params);
                if let Some(o) = operation.as_object_mut() {
                    o.insert("operationId".into(), json!(unique_id(operation_id(method, path), &mut ids)));
                }
                item.insert(method.clone(), operation);
            }
        }
        let mut doc = json!({
            "openapi": "3.1.0",
            "info": {"title": host, "version": "observed", "description": "Observed from a network capture: shapes only, no values."},
            "paths": paths,
        });
        if let (false, Some(o)) = (self.scheme.is_empty(), doc.as_object_mut()) {
            o.insert("servers".into(), json!([{"url": format!("{}://{host}", self.scheme)}]));
        }
        json!({"host": host, "operations": self.ops.len(), "samples": samples, "openapi": doc})
    }
}

/// A path segment is written as is only if the caller listed it. Everything else (words, ids,
/// versions, names) could carry a person's data, so it becomes a parameter.
fn is_route_literal(seg: &str, allowed: &[String]) -> bool {
    seg.is_empty() || allowed.iter().any(|w| w == seg)
}

/// Turn a request path into an OpenAPI path and its parameters. Every segment the caller did not
/// list becomes a parameter: `{segment_1}`, `{segment_2}` by position, and the shape placeholders
/// `{n}`, `{uuid}`, `{hex}`, `{date}` (repeats: `{n_2}`). Only a segment as written can be listed:
/// listing `{n}` never keeps the placeholder a listed-nowhere `42` turns into.
fn openapi_path(raw_path: &str, allowed: &[String]) -> (String, Vec<Value>) {
    let mut seen: BTreeMap<&str, u32> = BTreeMap::new();
    let mut segment_count = 0u32;
    let mut params = Vec::new();
    let segments: Vec<String> = raw_path
        .split('/')
        .map(|raw| {
            if is_route_literal(raw, allowed) {
                return raw.to_string();
            }
            let seg = path_template(raw);
            let (name, schema) = match seg.as_str() {
                "{n}" | "{uuid}" | "{hex}" | "{date}" => {
                    let (bare, schema) = match seg.as_str() {
                        "{n}" => ("n", json!({"type": "integer"})),
                        "{uuid}" => ("uuid", json!({"type": "string", "format": "uuid"})),
                        "{hex}" => ("hex", json!({"type": "string"})),
                        _ => ("date", json!({"type": "string", "format": "date"})),
                    };
                    let count = seen.entry(bare).or_insert(0);
                    *count += 1;
                    (if *count == 1 { bare.to_string() } else { format!("{bare}_{count}") }, schema)
                }
                _ => {
                    segment_count += 1;
                    (format!("segment_{segment_count}"), json!({"type": "string"}))
                }
            };
            params.push(json!({"name": name, "in": "path", "required": true, "schema": schema}));
            format!("{{{name}}}")
        })
        .collect();
    let path = segments.join("/");
    (if path.starts_with('/') { path } else { format!("/{path}") }, params)
}

/// `get /v1/users/{n}` → `get_v1_users_by_n`.
fn operation_id(method: &str, path: &str) -> String {
    let mut id = method.to_string();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        let (prefix, seg) = match seg.strip_prefix('{').and_then(|r| r.strip_suffix('}')) {
            Some(name) => ("_by", name),
            None => ("", seg),
        };
        id.push_str(prefix);
        id.push('_');
        id.extend(seg.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }));
    }
    if id == method { format!("{method}_root") } else { id }
}

/// Make an id unique in its document with a numeric suffix (`_2`, `_3`).
fn unique_id(base: String, taken: &mut BTreeSet<String>) -> String {
    let mut id = base.clone();
    let mut n = 1;
    while !taken.insert(id.clone()) {
        n += 1;
        id = format!("{base}_{n}");
    }
    id
}

#[derive(Default)]
struct OpAcc {
    samples: u64,
    path_params: Vec<Value>,
    query: BTreeMap<String, u64>,
    request: BodyAcc,
    responses: BTreeMap<String, ResponseAcc>,
}

#[derive(Default)]
struct BodyAcc {
    samples: u64,
    by_mime: BTreeMap<String, Node>,
}

#[derive(Default)]
struct ResponseAcc {
    samples: u64,
    by_mime: BTreeMap<String, Option<Node>>,
}

impl OpAcc {
    fn add(&mut self, e: &Value) {
        self.samples += 1;
        // A name is counted once per request, as the person who wrote it meant it (`%71` is `q`).
        let names: BTreeSet<String> =
            e.get("query_parameters").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(decode_query_name).collect();
        for n in names {
            *self.query.entry(n).or_default() += 1;
        }
        if let Some(declared) = e.get("request_mime").and_then(Value::as_str) {
            self.request.samples += 1;
            let (mime, outline) = match body_shape(e.get("request_body")) {
                Some(shape) => shape,
                None => (declared.split(';').next().unwrap_or("").trim().to_ascii_lowercase(), None),
            };
            if !mime.is_empty() {
                // A body with nothing to outline keeps its media type and counts as a missing
                // observation, so no field is required on the strength of the other samples.
                let node = self.request.by_mime.entry(mime).or_default();
                match outline {
                    Some(outline) => node.add(&outline),
                    None => {
                        node.seen += 1;
                        node.missing += 1;
                    }
                }
            }
        }
        let status = e.get("status").and_then(Value::as_u64).filter(|s| (100..=599).contains(s)).map_or("default".to_string(), |s| s.to_string());
        let r = self.responses.entry(status).or_default();
        r.samples += 1;
        let mime = str_of(e, "response_mime").split(';').next().unwrap_or("").trim().to_ascii_lowercase();
        if let Some(outline) = e.get("response_body").and_then(|b| b.get("outline")) {
            let slot = r.by_mime.entry(if mime.is_empty() { "application/json".into() } else { mime }).or_insert(None);
            slot.get_or_insert_with(Node::default).add(&Outline::Json(outline));
        } else if !mime.is_empty() {
            let node = r.by_mime.entry(mime).or_insert_with(|| Some(Node::default())).get_or_insert_with(Node::default);
            node.seen += 1;
            node.missing += 1;
        }
    }

    fn operation(&self, path_params: &[Value]) -> Value {
        let mut params: Vec<Value> = path_params.to_vec();
        for (name, n) in &self.query {
            params.push(json!({"name": name, "in": "query", "required": *n == self.samples, "schema": {}, "x-observed-samples": n}));
        }
        let mut responses = Map::new();
        for (status, r) in &self.responses {
            let mut resp = json!({"description": "Observed response", "x-observed-samples": r.samples});
            let content: Map<String, Value> =
                r.by_mime.iter().map(|(mime, node)| (mime.clone(), json!({"schema": node.as_ref().map_or(json!({}), |n| n.schema(true, false))}))).collect();
            if let (false, Some(o)) = (content.is_empty(), resp.as_object_mut()) {
                o.insert("content".into(), Value::Object(content));
            }
            responses.insert(status.clone(), resp);
        }
        let mut op = json!({"x-observed-samples": self.samples, "responses": responses});
        if let Some(o) = op.as_object_mut() {
            if !params.is_empty() {
                o.insert("parameters".into(), Value::Array(params));
            }
            if self.request.samples > 0 {
                let content: Map<String, Value> =
                    self.request.by_mime.iter().map(|(mime, n)| (mime.clone(), json!({"schema": n.schema(true, false)}))).collect();
                let mut body = json!({"required": self.request.samples == self.samples, "x-observed-samples": self.request.samples});
                if let (false, Some(b)) = (content.is_empty(), body.as_object_mut()) {
                    b.insert("content".into(), Value::Object(content));
                }
                o.insert("requestBody".into(), body);
            }
        }
        op
    }
}

/// The shape of a request body that has one: JSON outlines and form or multipart field names.
fn body_shape(body: Option<&Value>) -> Option<(String, Option<Outline<'_>>)> {
    let body = body?;
    match str_of(body, "kind") {
        "json" => Some((
            body.get("mime")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("application/json")
                .split(';')
                .next()
                .unwrap_or("application/json")
                .trim()
                .to_string(),
            body.get("outline").map(Outline::Json),
        )),
        kind @ ("form" | "multipart") => {
            let mime = if kind == "form" { "application/x-www-form-urlencoded" } else { "multipart/form-data" };
            Some((mime.into(), Some(Outline::Fields(body.get("fields").and_then(Value::as_array).map(Vec::as_slice).unwrap_or_default()))))
        }
        _ => None,
    }
}

enum Outline<'a> {
    Json(&'a Value),
    Fields(&'a [Value]),
}

/// What every sample said about one value: types, object fields with how often each appeared,
/// and the array element shape.
#[derive(Default)]
struct Node {
    seen: u64,
    missing: u64,
    types: BTreeSet<&'static str>,
    objects: u64,
    props: BTreeMap<String, Node>,
    items: Option<Box<Node>>,
}

impl Node {
    fn add(&mut self, o: &Outline<'_>) {
        self.seen += 1;
        match o {
            Outline::Json(v) => self.visit(v, 0),
            Outline::Fields(names) => {
                self.types.insert("object");
                self.objects += 1;
                for n in names.iter().filter_map(Value::as_str).collect::<BTreeSet<_>>() {
                    self.props.entry(n.to_string()).or_default().leaf("string");
                }
            }
        }
    }

    fn leaf(&mut self, ty: &'static str) {
        self.seen += 1;
        self.types.insert(ty);
    }

    fn visit(&mut self, v: &Value, depth: usize) {
        if depth > 12 {
            return;
        }
        match v {
            Value::String(s) => match s.as_str() {
                "string" => drop(self.types.insert("string")),
                "integer" => drop(self.types.insert("integer")),
                "number" => drop(self.types.insert("number")),
                "boolean" => drop(self.types.insert("boolean")),
                "null" => drop(self.types.insert("null")),
                _ => {}
            },
            Value::Object(o) => {
                if let Some(list) = o.get("one_of").and_then(Value::as_array) {
                    for alt in list {
                        self.visit(alt, depth + 1);
                    }
                } else if o.get("type").and_then(Value::as_str) == Some("object") {
                    self.types.insert("object");
                    self.objects += 1;
                    for (k, child) in o.get("properties").and_then(Value::as_object).into_iter().flatten() {
                        let n = self.props.entry(k.clone()).or_default();
                        n.seen += 1;
                        n.visit(child, depth + 1);
                    }
                } else if o.get("type").and_then(Value::as_str) == Some("array") {
                    self.types.insert("array");
                    let items = self.items.get_or_insert_with(Default::default);
                    items.seen += 1;
                    if let Some(inner) = o.get("items") {
                        items.visit(inner, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }

    fn schema(&self, top: bool, in_array: bool) -> Value {
        let mut s = Map::new();
        match self.types.len() {
            0 => {}
            1 => {
                if let Some(t) = self.types.iter().next() {
                    s.insert("type".into(), json!(t));
                }
            }
            _ => {
                s.insert("type".into(), json!(self.types));
            }
        }
        if self.types.contains("object") {
            let props: Map<String, Value> = self.props.iter().map(|(k, n)| (k.clone(), n.schema(false, in_array))).collect();
            let required: Vec<&String> =
                self.props.iter().filter(|(_, n)| n.seen == self.objects && self.missing == 0 && self.objects > 0 && !in_array).map(|(k, _)| k).collect();
            s.insert("properties".into(), Value::Object(props));
            if !required.is_empty() {
                s.insert("required".into(), json!(required));
            }
        }
        if let Some(items) = &self.items {
            s.insert("items".into(), items.schema(false, true));
        }
        if !top {
            s.insert("x-observed-samples".into(), json!(self.seen));
        }
        Value::Object(s)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two hosts; `nickname` appears in only one of two user responses; the second host shows a
    /// repeated placeholder and a form body.
    const HAR: &str = r#"{"log":{"version":"1.2","entries":[
      {"request":{"method":"GET","url":"https://api.one.test/v1/users/42?page=2","headers":[]},
       "response":{"status":200,"headers":[],"content":{"size":9,"mimeType":"application/json","text":"{\"id\":42,\"name\":\"Ann\",\"nickname\":\"A\"}"}}},
      {"request":{"method":"GET","url":"https://api.one.test/v1/users/7","headers":[]},
       "response":{"status":200,"headers":[],"content":{"size":9,"mimeType":"application/json","text":"{\"id\":7,\"name\":\"Bob\"}"}}},
      {"request":{"method":"POST","url":"https://api.one.test/v1/users","headers":[],"postData":{"mimeType":"application/json","text":"{\"name\":\"Zed\"}"}},
       "response":{"status":201,"headers":[],"content":{"size":2,"mimeType":"application/json","text":"{\"id\":1}"}}},
      {"request":{"method":"POST","url":"http://cdn.two.test/a/1/b/2","headers":[],"postData":{"mimeType":"application/x-www-form-urlencoded","text":"k=v"}},
       "response":{"status":204,"headers":[],"content":{"size":0,"mimeType":""}}}
    ]}}"#;

    fn export() -> Value {
        export_openapi(HAR.as_bytes(), &[], &["v1".to_string(), "users".to_string()], 1000).unwrap()
    }

    fn doc<'a>(v: &'a Value, host: &str) -> &'a Value {
        v["documents"].as_array().unwrap().iter().find(|d| d["host"] == host).map(|d| &d["openapi"]).unwrap()
    }

    #[test]
    fn one_document_per_host_with_one_operation_per_method_and_template() {
        let v = export();
        assert_eq!(v["documents"].as_array().unwrap().len(), 2);
        let one = doc(&v, "api.one.test");
        let mut ops: Vec<String> =
            one["paths"].as_object().unwrap().iter().flat_map(|(p, item)| item.as_object().unwrap().keys().map(move |m| format!("{m} {p}"))).collect();
        ops.sort();
        assert_eq!(ops, ["get /v1/users/{n}", "post /v1/users"]);
        assert_eq!(one["servers"][0]["url"], "https://api.one.test");
        let two = doc(&v, "cdn.two.test");
        // Nothing the caller did not list stays literal.
        let post = &two["paths"]["/{segment_1}/{n}/{segment_2}/{n_2}"]["post"];
        assert!(post["parameters"].as_array().unwrap().len() == 4);
        assert!(post["requestBody"]["content"]["application/x-www-form-urlencoded"].is_object());
    }

    #[test]
    fn a_field_seen_in_only_some_samples_is_optional() {
        let v = export();
        let get = &doc(&v, "api.one.test")["paths"]["/v1/users/{n}"]["get"];
        let schema = &get["responses"]["200"]["content"]["application/json"]["schema"];
        let required: Vec<&str> = schema["required"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        assert!(required.contains(&"id") && required.contains(&"name"), "{schema}");
        assert!(!required.contains(&"nickname"), "{schema}");
        assert_eq!(schema["properties"]["nickname"]["x-observed-samples"], 1);
        assert_eq!(get["x-observed-samples"], 2);
        let page = get["parameters"].as_array().unwrap().iter().find(|p| p["name"] == "page").unwrap();
        assert_eq!(page["required"], false);
    }

    #[test]
    fn no_sample_value_is_copied() {
        let text = export().to_string();
        for value in ["Ann", "Bob", "Zed"] {
            assert!(!text.contains(value), "{value} leaked");
        }
    }

    #[test]
    fn a_capture_that_is_not_har_is_an_error() {
        assert!(export_openapi(b"not json", &[], &[], 10).is_err());
    }

    fn path_keys(v: &Value, host: &str) -> Vec<String> {
        doc(v, host)["paths"].as_object().unwrap().keys().cloned().collect()
    }

    fn export_with(urls: &[&str], allowed: &[&str]) -> Value {
        let entries: Vec<String> = urls
            .iter()
            .map(|u| {
                format!(
                    r#"{{"request":{{"method":"GET","url":"{u}","headers":[]}},"response":{{"status":200,"headers":[],"content":{{"size":0,"mimeType":""}}}}}}"#
                )
            })
            .collect();
        let har = format!(r#"{{"log":{{"version":"1.2","entries":[{}]}}}}"#, entries.join(","));
        let allowed: Vec<String> = allowed.iter().map(|w| w.to_string()).collect();
        export_openapi(har.as_bytes(), &[], &allowed, 100).unwrap()
    }

    #[test]
    fn listing_a_placeholder_never_keeps_the_value_it_stands_for() {
        // `42` is not listed, so it is a parameter even when the caller listed the word `{n}`.
        let v = export_with(&["https://h.test/42"], &["{n}"]);
        assert_eq!(path_keys(&v, "h.test"), ["/{n}"]);
        let params = &doc(&v, "h.test")["paths"]["/{n}"]["get"]["parameters"];
        assert!(params.as_array().is_some_and(|p| p.iter().any(|p| p["name"] == "n" && p["in"] == "path" && p["required"] == true)), "{params}");
        // Listing the value as written keeps it.
        assert_eq!(path_keys(&export_with(&["https://h.test/42"], &["42"]), "h.test"), ["/42"]);
    }

    #[test]
    fn a_query_name_is_one_parameter_however_it_was_encoded() {
        let v = export_with(&["https://h.test/a?q=one", "https://h.test/a?%71=two", "https://h.test/a?q=1&%71=2"], &["a"]);
        let get = &doc(&v, "h.test")["paths"]["/a"]["get"];
        let params: Vec<&Value> = get["parameters"].as_array().unwrap().iter().filter(|p| p["in"] == "query").collect();
        assert_eq!(params.len(), 1, "{params:?}");
        assert_eq!((params[0]["name"].as_str(), params[0]["required"].clone(), params[0]["x-observed-samples"].clone()), (Some("q"), json!(true), json!(3)));
    }

    #[test]
    fn a_form_field_read_from_encoded_text_has_its_decoded_name() {
        let har = r#"{"log":{"version":"1.2","entries":[
          {"request":{"method":"POST","url":"https://h.test/f","headers":[],"postData":{"mimeType":"application/x-www-form-urlencoded","text":"first+name=x&first%20name=y&last=z"}},
           "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}}]}}"#;
        let v = export_openapi(har.as_bytes(), &[], &["f".to_string()], 10).unwrap();
        let schema = &doc(&v, "h.test")["paths"]["/f"]["post"]["requestBody"]["content"]["application/x-www-form-urlencoded"]["schema"];
        let mut names: Vec<&str> = schema["properties"].as_object().unwrap().keys().map(String::as_str).collect();
        names.sort();
        assert_eq!(names, ["first name", "last"], "{schema}");
    }

    #[test]
    fn a_hidden_value_is_not_kept_as_a_literal_in_any_encoding() {
        let har = r#"{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://h.test/users/x","headers":[]},"response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}}]}}"#;
        for spelling in [
            "hello%20world",
            "hello+world",
            "HELLO%20WORLD",
            "hello world",
            "%68ello%20world",
            "%2568ello%2520world",
            "%252568ello+world",
            "HeLLo%20WoRLD",
            "%48eLLo%20WoRLD",
            "%48ELLO+world",
            " hello%20world ",
        ] {
            let allowed = ["users".to_string(), spelling.to_string()];
            let v = export_openapi(har.as_bytes(), &["hello world".to_string()], &allowed, 10).unwrap();
            assert_eq!(v["literal_segments"]["applied"], json!(["users"]), "{spelling}");
            assert_eq!(v["literal_segments"]["rejected_as_hidden_values"], 1, "{spelling}");
        }
        // 17 layers of percent-encoding never settle within the round limit; 16 layers do.
        let layers = |n: usize| (0..n).fold("hello world".to_string(), |w, _| w.replace('%', "%25").replace(' ', "%20"));
        for (n, rejected) in [(16, 1), (17, 1), (40, 1)] {
            let v = export_openapi(har.as_bytes(), &["hello world".to_string()], &["users".to_string(), layers(n)], 10).unwrap();
            assert_eq!(v["literal_segments"]["applied"], json!(["users"]), "{n} layers");
            assert_eq!(v["literal_segments"]["rejected_as_hidden_values"], rejected, "{n} layers");
        }
        // The inverse: a hidden value in 17 layers cannot be compared, so no literal is applied.
        let hidden_deep = layers(17);
        let v = export_openapi(har.as_bytes(), &[hidden_deep], &["users".to_string(), "hello world".to_string()], 10).unwrap();
        assert_eq!(v["literal_segments"]["applied"], json!([]));
        assert_eq!(v["literal_segments"]["rejected_as_hidden_values"], 2);
        assert!(!v.to_string().contains("hello"), "{v}");
        // An unrelated word that never settles is rejected too, since its content is unknown.
        let deep = (0..20).fold("zzz".to_string(), |w, _| w.replace('%', "%25").replace('z', "%7A"));
        let v = export_openapi(har.as_bytes(), &["hello world".to_string()], &[deep], 10).unwrap();
        assert_eq!(v["literal_segments"]["applied"], json!([]));
        // A word unrelated to the hidden value is still applied.
        let v = export_openapi(har.as_bytes(), &["hello world".to_string()], &["%75sers".to_string()], 10).unwrap();
        assert_eq!(v["literal_segments"]["applied"], json!(["%75sers"]));
    }

    #[test]
    fn nothing_stays_literal_unless_the_caller_lists_it() {
        let v = export_with(&["https://h.test/users/admin", "https://h.test/v1/users/alice", "https://h.test/users/alice/orders"], &[]);
        assert_eq!(path_keys(&v, "h.test"), ["/{segment_1}/{segment_2}", "/{segment_1}/{segment_2}/{segment_3}"]);
        let text = v.to_string();
        for leak in ["admin", "alice", "users", "orders", "v1"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
    }

    #[test]
    fn a_word_the_caller_lists_stays_literal() {
        let urls = ["https://h.test/v1/acme-portal/alice"];
        assert_eq!(path_keys(&export_with(&urls, &["v1", "acme-portal"]), "h.test"), ["/v1/acme-portal/{segment_1}"]);
        assert_eq!(path_keys(&export_with(&urls, &["acme-portal"]), "h.test"), ["/{segment_1}/acme-portal/{segment_2}"]);
    }

    #[test]
    fn a_listed_word_that_is_a_hidden_value_is_dropped_and_reported() {
        let har = r#"{"log":{"version":"1.2","entries":[{"request":{"method":"GET","url":"https://h.test/users/admin","headers":[]},"response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}}]}}"#;
        let v = export_openapi(har.as_bytes(), &["admin".to_string()], &["users".to_string(), "admin".to_string()], 10).unwrap();
        let text = v.to_string();
        assert!(!text.contains("admin"), "{text}");
        assert_eq!(path_keys(&v, "h.test"), ["/users/{segment_1}"]);
        assert_eq!(v["literal_segments"]["applied"], json!(["users"]));
        assert_eq!(v["literal_segments"]["rejected_as_hidden_values"], 1);
    }

    #[test]
    fn operation_ids_are_derived_and_unique() {
        let v = export_with(&["https://h.test/v1/users/1", "https://h.test/v1/users/by_n"], &["v1", "users", "by_n"]);
        let d = doc(&v, "h.test");
        let mut ids: Vec<String> = d["paths"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|i| i.as_object().unwrap().values())
            .filter_map(|o| o["operationId"].as_str().map(String::from))
            .collect();
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"get_v1_users_by_n".to_string()), "{ids:?}");
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), 2, "operation ids collide");
    }

    #[test]
    fn path_segments_that_are_values_never_reach_the_document() {
        let har = r#"{"log":{"version":"1.2","entries":[
          {"request":{"method":"GET","url":"https://h.test/api/v1/users/alice@example.com/orders/Zk3Qw9TokenAbc","headers":[]},
           "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}},
          {"request":{"method":"GET","url":"https://h.test/api/v1/users/bob@example.com/orders/Pq8Lm2OtherTok","headers":[]},
           "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}}
        ]}}"#;
        let v = export_openapi(har.as_bytes(), &[], &["api", "v1", "users", "orders"].map(String::from), 100).unwrap();
        let text = v.to_string();
        for leak in ["alice", "bob", "example.com", "Zk3Qw9", "Pq8Lm2"] {
            assert!(!text.contains(leak), "{leak} leaked: {text}");
        }
        let paths = doc(&v, "h.test")["paths"].as_object().unwrap();
        assert_eq!(paths.keys().collect::<Vec<_>>(), ["/api/v1/users/{segment_1}/orders/{segment_2}"]);
        assert_eq!(paths.values().next().unwrap()["get"]["x-observed-samples"], 2);
    }

    #[test]
    fn a_later_outline_fills_a_schema_after_a_response_without_one() {
        let har = r#"{"log":{"version":"1.2","entries":[
          {"request":{"method":"GET","url":"https://h.test/thing","headers":[]},
           "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":"application/json"}}},
          {"request":{"method":"GET","url":"https://h.test/thing","headers":[]},
           "response":{"status":200,"headers":[],"content":{"size":9,"mimeType":"application/json","text":"{\"id\":1}"}}}
        ]}}"#;
        let v = export_openapi(har.as_bytes(), &[], &[], 100).unwrap();
        let schema =
            &doc(&v, "h.test")["paths"].as_object().unwrap().values().next().unwrap()["get"]["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["properties"]["id"]["type"], "integer", "{schema}");
        assert!(schema.get("required").is_none(), "{schema}");
    }

    #[test]
    fn nullable_nested_objects_keep_required_fields() {
        let har = json!({"log":{"version":"1.2","entries":[
            {"request":{"method":"GET","url":"https://h.test/a","headers":[]},"response":{"status":200,"headers":[],"content":{"mimeType":"application/json","text":"{\"item\":null}"}}},
            {"request":{"method":"GET","url":"https://h.test/a","headers":[]},"response":{"status":200,"headers":[],"content":{"mimeType":"application/json","text":"{\"item\":{\"id\":1}}"}}}
        ]}});
        let v = export_openapi(har.to_string().as_bytes(), &[], &[], 10).unwrap();
        let schema =
            &doc(&v, "h.test")["paths"].as_object().unwrap().values().next().unwrap()["get"]["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["properties"]["item"]["required"], json!(["id"]), "{schema}");
    }

    #[test]
    fn listed_numeric_segments_remain_literal() {
        let v = export_with(&["https://h.test/reports/2026"], &["reports", "2026"]);
        assert_eq!(path_keys(&v, "h.test"), ["/reports/2026"]);
    }

    #[test]
    fn structurally_identical_paths_share_an_operation() {
        let v = export_with(&["https://h.test/users/42", "https://h.test/users/alice"], &["users"]);
        let paths = doc(&v, "h.test")["paths"].as_object().unwrap();
        assert_eq!(paths.len(), 1, "{paths:?}");
        let op = &paths.values().next().unwrap()["get"];
        assert_eq!(op["x-observed-samples"], 2);
        let variants = op["parameters"][0]["schema"]["anyOf"].as_array().unwrap();
        assert!(variants.contains(&json!({"type":"integer"})) && variants.contains(&json!({"type":"string"})));
    }

    #[test]
    fn repeated_form_fields_do_not_imply_required() {
        let mut node = Node::default();
        node.add(&Outline::Fields(&[json!("tag"), json!("tag")]));
        node.add(&Outline::Fields(&[]));
        assert!(node.schema(true, false).get("required").is_none());
    }

    #[test]
    fn json_request_preserves_recorded_media_type() {
        let har = json!({"log":{"version":"1.2","entries":[{
            "request":{"method":"POST","url":"https://h.test/a","headers":[],"postData":{"mimeType":"Application/Vnd.Api+Json","text":"{\"id\":1}"}},
            "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}
        }]}});
        let v = export_openapi(har.to_string().as_bytes(), &[], &[], 10).unwrap();
        let op = &doc(&v, "h.test")["paths"].as_object().unwrap().values().next().unwrap()["post"];
        assert!(op["requestBody"]["content"]["application/vnd.api+json"].is_object(), "{op}");
    }

    #[test]
    fn a_request_body_without_an_outline_keeps_its_media_type_and_counts_as_missing() {
        let post = |path: &str, post_data: Value| {
            json!({"request":{"method":"POST","url":format!("https://h.test/{path}"),"headers":[],"postData":post_data},
                "response":{"status":200,"headers":[],"content":{"size":0,"mimeType":""}}})
        };
        let har = json!({"log":{"version":"1.2","entries":[
            post("a", json!({"mimeType":"application/json"})),
            post("a", json!({"mimeType":"application/json","text":"{\"id\":1}"})),
            post("b", json!({"mimeType":"Text/Plain; charset=utf-8","text":"hello"})),
        ]}});
        let v = export_openapi(har.to_string().as_bytes(), &[], &["a".into(), "b".into()], 10).unwrap();
        let paths = &doc(&v, "h.test")["paths"];
        let a = &paths["/a"]["post"]["requestBody"];
        assert_eq!((a["required"].clone(), a["x-observed-samples"].clone()), (json!(true), json!(2)), "{a}");
        let schema = &a["content"]["application/json"]["schema"];
        assert!(schema["properties"]["id"].is_object() && schema.get("required").is_none(), "{a}");
        let b = &paths["/b"]["post"]["requestBody"];
        assert!(b["content"]["text/plain"].is_object(), "{b}");
        assert!(!v.to_string().contains("hello"), "{v}");
    }
}
