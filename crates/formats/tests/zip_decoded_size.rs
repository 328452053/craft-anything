use craft_anything_formats::zip::{self, ZipEntry, ZipError};

fn deflated(body: &[u8]) -> (Vec<u8>, ZipEntry) {
    let compressed = miniz_oxide::deflate::compress_to_vec(body, 6);
    let mut data = vec![0; 30];
    data[..4].copy_from_slice(b"PK\x03\x04");
    data.extend_from_slice(&compressed);
    let entry = ZipEntry {
        name: "payload".into(),
        method: 8,
        flags: 0,
        crc32: zip::crc32(body),
        compressed_size: compressed.len() as u64,
        uncompressed_size: body.len() as u64,
        local_header_offset: 0,
        is_dir: false,
        encrypted: false,
        unix_mode: None,
    };
    (data, entry)
}

#[test]
fn decoded_length_must_match_the_directory_even_when_the_crc_matches() {
    let (data, good) = deflated(b"complete body");
    for declared in [1, good.uncompressed_size + 1] {
        let entry = ZipEntry { uncompressed_size: declared, ..good.clone() };
        assert!(matches!(zip::read_entry(&data, &entry, 100), Err(ZipError::Corrupt(_))));
        assert!(matches!(zip::read_entry_unverified(&data, &entry, 100), Err(ZipError::Corrupt(_))));
    }
    assert_eq!(zip::read_entry(&data, &good, 100).unwrap(), b"complete body");
}

#[test]
fn the_first_bytes_of_an_entry_are_read_without_the_rest() {
    let body: Vec<u8> = (0..20_000u32).flat_map(|i| (i * i).to_le_bytes()).collect();
    let (data, entry) = deflated(&body);
    assert_eq!(zip::read_entry_head(&data, &entry, 8).unwrap(), body[..8]);
    // Damage further on doesn't matter: nothing there is unpacked.
    let cut = ZipEntry { compressed_size: entry.compressed_size / 2, ..entry.clone() };
    assert_eq!(zip::read_entry_head(&data, &cut, 8).unwrap(), body[..8]);
    assert!(zip::read_entry_head(&data, &ZipEntry { method: 12, ..entry.clone() }, 8).is_none());
    assert!(zip::read_entry_head(&data, &ZipEntry { encrypted: true, ..entry }, 8).is_none());
    let (data, short) = deflated(b"abc");
    assert_eq!(zip::read_entry_head(&data, &short, 8).unwrap(), b"abc");
    let stored = |bytes: &[u8]| {
        let data = craft_anything_testkit::electron::zip_stored(&[("payload", bytes)]);
        let entry = zip::parse(&data, 10).unwrap().entries.remove(0);
        (data, entry)
    };
    let (data, entry) = stored(b"hello world");
    assert_eq!(zip::read_entry_head(&data, &entry, 5).unwrap(), b"hello");
    // Empty blocks in front are passed, but not without end.
    for (empty, read) in [(3, Some(b"hello".to_vec())), (2_000, None)] {
        let (data, entry) = stored(&[[0, 0, 0, 0xff, 0xff].repeat(empty), b"\x01\x05\0\xfa\xffhello".to_vec()].concat());
        assert_eq!(zip::read_entry_head(&data, &ZipEntry { method: 8, ..entry }, 5), read);
    }
}

#[test]
fn stored_length_must_also_match_the_directory() {
    let data = craft_anything_testkit::electron::zip_stored(&[("payload", b"hello")]);
    let mut entry = zip::parse(&data, 10).unwrap().entries.remove(0);
    entry.uncompressed_size = 4;
    assert!(matches!(zip::read_entry(&data, &entry, 100), Err(ZipError::Corrupt(_))));
}
