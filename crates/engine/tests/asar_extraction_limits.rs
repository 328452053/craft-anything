use craft_anything_engine::evidence::ErrorCode;
use craft_anything_engine::{CallOptions, Caller, Engine, ToolOutput};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

fn archive(files: Value) -> Vec<u8> {
    archive_with_data(files, b"kept")
}

/// An ASAR whose packed data section is `data`.
fn archive_with_data(files: Value, data: &[u8]) -> Vec<u8> {
    let json = serde_json::to_vec(&json!({ "files": files })).unwrap();
    let padding = (4 - json.len() % 4) % 4;
    let payload = json.len() + 4 + padding;
    let mut bytes = 4u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&u32::try_from(payload + 4).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(payload).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(json.len()).unwrap().to_le_bytes());
    bytes.extend_from_slice(&json);
    bytes.extend(std::iter::repeat_n(0, padding));
    bytes.extend_from_slice(data);
    bytes
}

fn evidence(output: ToolOutput) -> Value {
    let ToolOutput::Evidence(record) = output else { panic!("expected evidence") };
    assert!(record.verify());
    serde_json::to_value(&*record).unwrap()
}

fn extract(engine: &Engine, params: Value, relative: &str) -> (Value, Vec<u8>) {
    let output = evidence(engine.call("core_archive_extract", params, CallOptions::new(Caller::Mcp)).unwrap());
    let directory = std::path::PathBuf::from(output["result"]["output_directory"].as_str().unwrap());
    let bytes = std::fs::read(directory.join(relative));
    // Remove the baseline's incorrectly complete result before checking its evidence too.
    std::fs::remove_dir_all(directory).unwrap();
    (output, bytes.unwrap())
}

fn assert_partial_extraction(output: &Value) {
    assert_eq!(output["result"]["files_written"], 1);
    assert_eq!(output["result"]["bytes_written"], 4);
    assert!(output["result"]["skipped"].as_array().unwrap().is_empty());
    assert_eq!(output["coverage"]["status"], "partial");
    assert!(output["coverage"]["total"].is_null());
    let limitation = output["limitations"].as_array().unwrap().iter().find(|limit| limit["code"] == "truncated").unwrap();
    assert!(limitation["message"].as_str().unwrap().contains("not read"));
}

fn path_limited_archive(file: &str) -> Vec<u8> {
    let mut children: serde_json::Map<String, Value> = (0..4_000).map(|index| (format!("folder-{index:05}"), json!({ "files": {} }))).collect();
    for index in 0..15 {
        children = serde_json::Map::from_iter([(format!("{index:02}{}", "d".repeat(238)), json!({ "files": children }))]);
    }
    archive(json!({ file: { "size": 4, "offset": "0" }, "z": { "files": children } }))
}

#[test]
fn asar_entry_limits_keep_recovered_files_and_disclose_the_unread_remainder() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("limited.asar");
    std::fs::write(
        &path,
        archive(json!({
            "a.txt": { "size": 4, "offset": "0" },
            "b": { "files": { "hidden.txt": { "size": 4, "offset": "0" } } }
        })),
    )
    .unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, bytes) = extract(&engine, json!({"path": path, "max_files": 1}), "a.txt");
    assert_eq!(bytes, b"kept");
    assert_partial_extraction(&output);
}

#[test]
fn asar_path_limits_keep_inventory_and_extraction_partial_without_a_claimed_total() {
    let bytes = path_limited_archive("a.txt");
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("paths.asar");
    std::fs::write(&path, &bytes).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let inventory = evidence(engine.call("core_archive_show", json!({"path": path, "limit": 1}), CallOptions::new(Caller::Mcp)).unwrap());
    assert_eq!(inventory["coverage"]["status"], "partial");
    assert_eq!(inventory["result"]["truncated"], true);
    assert_eq!(inventory["result"]["entries"][0]["path"], "a.txt");
    let (output, extracted) = extract(&engine, json!({"path": path}), "a.txt");
    assert_eq!(extracted, b"kept");
    assert_partial_extraction(&output);
    assert_eq!(std::fs::read(path).unwrap(), bytes);
}

#[test]
fn a_complete_asar_still_extracts_at_the_entry_limit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("complete.asar");
    std::fs::write(&path, archive(json!({"folder": {"files": {"file.txt": {"size": 4, "offset": "0"}}}}))).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, bytes) = extract(&engine, json!({"path": path, "max_files": 1}), "folder/file.txt");
    assert_eq!(bytes, b"kept");
    assert_eq!(output["result"]["files_written"], 1);
    assert_eq!(output["coverage"]["status"], "complete");
    assert_eq!(output["coverage"]["total"], 1);
    assert!(!output["limitations"].as_array().unwrap().iter().any(|limit| limit["code"] == "truncated"));
}

/// A bundle whose files all live in its `<name>.asar.unpacked` sidecar folder, each filled with its own byte.
fn sidecar_bundle(directory: &Path, sidecars: &[(&str, usize)]) -> PathBuf {
    let side = directory.join("bundle.asar.unpacked");
    std::fs::create_dir_all(&side).unwrap();
    let mut files = serde_json::Map::new();
    for (index, (name, size)) in sidecars.iter().enumerate() {
        files.insert((*name).to_string(), json!({ "size": size, "unpacked": true }));
        std::fs::write(side.join(name), vec![b'a' + u8::try_from(index).unwrap(); *size]).unwrap();
    }
    let path = directory.join("bundle.asar");
    std::fs::write(&path, archive(Value::Object(files))).unwrap();
    path
}

fn extract_folder(engine: &Engine, params: Value) -> (Value, PathBuf) {
    let output = evidence(engine.call("core_archive_extract", params, CallOptions::new(Caller::Mcp)).unwrap());
    let folder = PathBuf::from(output["result"]["output_directory"].as_str().unwrap());
    (output, folder)
}

const BUDGET: u64 = 1_000;

#[test]
fn asar_sidecars_just_under_the_byte_budget_are_all_extracted() {
    let directory = tempfile::tempdir().unwrap();
    // Together one byte under the budget.
    let path = sidecar_bundle(directory.path(), &[("a.node", 600), ("b.node", 399)]);
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": BUDGET}));
    assert_eq!(std::fs::read(folder.join("a.node")).unwrap(), vec![b'a'; 600]);
    assert_eq!(std::fs::read(folder.join("b.node")).unwrap(), vec![b'b'; 399]);
    assert_eq!(output["result"]["files_written"], 2);
    assert_eq!(output["result"]["bytes_written"], 999);
    assert!(output["result"]["skipped"].as_array().unwrap().is_empty());
    assert_eq!(output["coverage"]["status"], "complete");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn asar_sidecars_just_over_the_byte_budget_are_refused_without_writing_past_it() {
    let directory = tempfile::tempdir().unwrap();
    // Together one byte over the budget.
    let path = sidecar_bundle(directory.path(), &[("a.node", 600), ("b.node", 401)]);
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": BUDGET}));
    assert_eq!(std::fs::read(folder.join("a.node")).unwrap(), vec![b'a'; 600]);
    assert!(!folder.join("b.node").exists());
    assert!(output["result"]["bytes_written"].as_u64().unwrap() <= BUDGET);
    assert_eq!(output["result"]["files_written"], 1);
    let skipped = output["result"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], "b.node");
    assert_eq!(skipped[0]["reason"], "file count or size limit reached");
    assert_eq!(output["coverage"]["status"], "partial");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn a_refused_asar_sidecar_does_not_stop_later_smaller_sidecars_that_still_fit() {
    let directory = tempfile::tempdir().unwrap();
    // The middle sidecar is refused (600 + 401 is over the budget); the last one fits in what is left (600 + 399 is not).
    let path = sidecar_bundle(directory.path(), &[("a-first.node", 600), ("b-refused.node", 401), ("c-small.node", 399)]);
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": BUDGET}));
    assert_eq!(std::fs::read(folder.join("a-first.node")).unwrap(), vec![b'a'; 600]);
    assert_eq!(std::fs::read(folder.join("c-small.node")).unwrap(), vec![b'c'; 399]);
    assert!(!folder.join("b-refused.node").exists());
    assert_eq!(output["result"]["files_written"], 2);
    assert_eq!(output["result"]["bytes_written"], 999);
    let skipped = output["result"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], "b-refused.node");
    assert_eq!(output["coverage"]["status"], "partial");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn asar_packed_bytes_count_against_the_budget_when_planning_sidecars() {
    let directory = tempfile::tempdir().unwrap();
    // The packed 5 bytes leave 5 of the 10-byte budget: the 6-byte sidecar is refused and the 5-byte one fits.
    let bundle = directory.path().join("packed.asar");
    let side = directory.path().join("packed.asar.unpacked");
    std::fs::create_dir_all(&side).unwrap();
    std::fs::write(side.join("b.txt"), b"bbbbbb").unwrap();
    std::fs::write(side.join("c.txt"), b"ccccc").unwrap();
    let files = json!({
        "a.txt": { "size": 5, "offset": "0" },
        "b.txt": { "size": 6, "unpacked": true },
        "c.txt": { "size": 5, "unpacked": true }
    });
    std::fs::write(&bundle, archive_with_data(files, b"aaaaa")).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": bundle, "max_bytes": 10}));
    assert_eq!(std::fs::read(folder.join("a.txt")).unwrap(), b"aaaaa");
    assert_eq!(std::fs::read(folder.join("c.txt")).unwrap(), b"ccccc");
    assert!(!folder.join("b.txt").exists());
    assert_eq!(output["result"]["files_written"], 2);
    assert_eq!(output["result"]["bytes_written"], 10);
    let skipped = output["result"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], "b.txt");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn zip_file_and_folder_of_the_same_name_do_not_use_budget_on_the_refused_member() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("conflict.zip");
    // "a/b.txt" cannot be written once "a" is a file, so it must not use up the 10-byte budget that "c.txt" needs.
    let members: &[(&str, &[u8])] = &[("a", b"aaaaa"), ("a/b.txt", b"bbbbb"), ("c.txt", b"ccccc")];
    std::fs::write(&path, craft_anything_testkit::electron::zip_stored(members)).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": 10}));
    assert_eq!(std::fs::read(folder.join("a")).unwrap(), b"aaaaa");
    assert_eq!(std::fs::read(folder.join("c.txt")).unwrap(), b"ccccc");
    assert_eq!(output["result"]["files_written"], 2);
    assert_eq!(output["result"]["bytes_written"], 10);
    let skipped = output["result"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], "a/b.txt");
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn zip_listing_limits_keep_known_files_and_disclose_missing_members() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("limited.zip");
    let members: &[(&str, &[u8])] = &[("a.txt", b"kept"), ("folder/", b""), ("folder/hidden.txt", b"kept")];
    let engine = Engine::new(craft_anything_engine::testing::session());
    for count in [2, 3] {
        std::fs::write(&path, craft_anything_testkit::electron::zip_stored(&members[..count])).unwrap();
        let (output, bytes) = extract(&engine, json!({"path": path, "max_files": 1}), "a.txt");
        assert_eq!(bytes, b"kept");
        if count == 3 {
            assert_partial_extraction(&output);
        } else {
            assert_eq!(output["coverage"]["status"], "complete");
            assert_eq!(output["coverage"]["total"], 1);
        }
    }
}

#[test]
fn js_app_map_preserves_asar_path_truncation_in_direct_and_packaged_folder_inputs() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("app.asar");
    std::fs::write(&path, path_limited_archive("a.js")).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    for input in [path.as_path(), directory.path()] {
        let output = evidence(engine.call("js_app_map", json!({"input_path": input}), CallOptions::new(Caller::Mcp)).unwrap());
        assert_eq!(output["result"]["modules_total"], 1);
        assert_eq!(output["coverage"]["status"], "partial");
        assert!(output["coverage"]["total"].is_null());
        let limitations = output["limitations"].as_array().unwrap();
        assert!(limitations.iter().any(|limit| limit["code"] == "truncated"));
        assert!(limitations.iter().any(|limit| limit["message"].as_str().is_some_and(|message| message.contains("path-byte") && message.contains("depth"))));
    }
}

#[test]
fn js_app_map_keeps_complete_coverage_for_a_fully_read_asar() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("complete.asar");
    std::fs::write(&path, archive(json!({"a.js": { "size": 4, "offset": "0" }}))).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let output = evidence(engine.call("js_app_map", json!({"input_path": path}), CallOptions::new(Caller::Mcp)).unwrap());
    assert_eq!(output["result"]["modules_total"], 1);
    assert_eq!(output["coverage"]["status"], "complete");
    assert_eq!(output["coverage"]["total"], 1);
    assert!(!output["limitations"].as_array().unwrap().iter().any(|limit| limit["code"] == "truncated"));
}

#[test]
fn a_zip_member_with_thousands_of_path_components_does_not_stop_later_members() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("deep.zip");
    // An empty member whose name has 4,000 components: it costs no budget, so it reaches planning.
    let deep = vec!["d"; 4_000].join("/");
    let members: &[(&str, &[u8])] = &[(deep.as_str(), b""), ("c.txt", b"ccccc")];
    std::fs::write(&path, craft_anything_testkit::electron::zip_stored(members)).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": 10}));
    assert_eq!(std::fs::read(folder.join("c.txt")).unwrap(), b"ccccc");
    assert_eq!(output["result"]["files_written"], 1);
    assert_eq!(output["result"]["bytes_written"], 5);
    // The deep member is not written, and the report says why rather than dropping it silently.
    let skipped = output["result"]["skipped"].as_array().unwrap();
    assert_eq!(skipped.len(), 1);
    assert_eq!(skipped[0]["path"], deep.as_str());
    assert!(!skipped[0]["reason"].as_str().unwrap().is_empty());
    assert_eq!(output["coverage"]["status"], "partial");
    std::fs::remove_dir_all(folder).unwrap();
}

/// Flip the first byte of `data` in an archive, so its stored CRC no longer matches.
fn break_member(bytes: &mut [u8], data: &[u8]) {
    let pos = bytes.windows(data.len()).position(|w| w == data).unwrap();
    bytes[pos] = b'j';
}

#[test]
fn a_broken_crc_member_refused_by_name_still_fails_the_extraction() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("clash.zip");
    // "a/b.txt" can't be written once "a" is a file, but it is within the budget, so its broken CRC must still refuse.
    let mut bytes = craft_anything_testkit::electron::zip_stored(&[("a", b"aaaaa"), ("a/b.txt", b"bbbbb")]);
    break_member(&mut bytes, b"bbbbb");
    std::fs::write(&path, bytes).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let Err(err) = engine.call("core_archive_extract", json!({"path": path, "max_bytes": 100}), CallOptions::new(Caller::Mcp)) else {
        panic!("a broken CRC inside the budget must refuse the extraction");
    };
    assert_eq!(err.code, ErrorCode::FileHashMismatch);
}

#[test]
fn an_overlong_name_with_a_broken_crc_still_fails_the_extraction() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("long.zip");
    let long = format!("{}.txt", "x".repeat(255));
    let mut bytes = craft_anything_testkit::electron::zip_stored(&[(long.as_str(), b"bbbbb"), ("z.txt", b"ccccc")]);
    break_member(&mut bytes, b"bbbbb");
    std::fs::write(&path, bytes).unwrap();
    let engine = Engine::new(craft_anything_engine::testing::session());
    let Err(err) = engine.call("core_archive_extract", json!({"path": path, "max_bytes": 100}), CallOptions::new(Caller::Mcp)) else {
        panic!("a broken CRC inside the budget must refuse the extraction");
    };
    assert_eq!(err.code, ErrorCode::FileHashMismatch);
}

#[test]
fn an_overlong_name_does_not_use_up_max_bytes_in_a_zip_or_an_asar() {
    let directory = tempfile::tempdir().unwrap();
    let long = format!("{}.txt", "x".repeat(255));
    let engine = Engine::new(craft_anything_engine::testing::session());
    let zip = directory.path().join("long.zip");
    std::fs::write(&zip, craft_anything_testkit::electron::zip_stored(&[(long.as_str(), b"aaaaa"), ("z.txt", b"ccccc")])).unwrap();
    let asar = directory.path().join("long.asar");
    std::fs::write(&asar, craft_anything_testkit::electron::asar(&[(long.as_str(), b"aaaaa"), ("z.txt", b"ccccc")])).unwrap();
    for path in [zip, asar] {
        let (output, folder) = extract_folder(&engine, json!({"path": path, "max_bytes": 5}));
        assert_eq!(std::fs::read(folder.join("z.txt")).unwrap(), b"ccccc", "{output}");
        assert_eq!(output["result"]["files_written"], 1);
        assert_eq!(output["result"]["bytes_written"], 5);
        let skipped = output["result"]["skipped"].as_array().unwrap();
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0]["path"], long.as_str());
        std::fs::remove_dir_all(folder).unwrap();
    }
}
