// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only decoder check for an offline registry console dump.
use registry::{
    pickle::PickledStream,
    schema::prelude::{Authentication, ObjectInner, ObjectType},
    types::{EnumImpl, ObjectImpl},
};
use std::io::{self, BufRead};

fn escaped(input: &str) -> Result<Vec<u8>, String> {
    let input = input.as_bytes();
    let mut result = Vec::new();
    let mut offset = 0;
    while offset < input.len() {
        if input[offset] == b'\\' {
            if input.get(offset + 1) != Some(&b'x') || offset + 4 > input.len() {
                return Err("Invalid escaped byte".into());
            }
            let hex = std::str::from_utf8(&input[offset + 2..offset + 4])
                .map_err(|_| "Invalid hex byte")?;
            result.push(u8::from_str_radix(hex, 16).map_err(|_| "Invalid hex byte")?);
            offset += 4;
        } else {
            result.push(input[offset]);
            offset += 1;
        }
    }
    Ok(result)
}

fn check_record(object_type: ObjectType, value: &[u8], canonical: bool) -> Result<(), String> {
    let mut stream = PickledStream::new(value).ok_or("Invalid record frame")?;
    let object = ObjectInner::unpickle(object_type, &mut stream).ok_or("Cannot decode record")?;
    if stream.remaining_len() != 0 {
        return Err("Trailing record bytes".into());
    }
    let bytes = object.to_pickled_vec();
    if canonical && bytes != value {
        return Err("Record changes on community serialization; migration review required".into());
    }
    let mut stream = PickledStream::new(&bytes).ok_or("Invalid round-trip frame")?;
    let restored =
        ObjectInner::unpickle(object_type, &mut stream).ok_or("Cannot decode round-trip")?;
    if stream.remaining_len() != 0 || format!("{object:?}") != format!("{restored:?}") {
        return Err("Public fields changed during round-trip".into());
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut canonical = false;
    match std::env::args().nth(1).as_deref() {
        Some("--help") => {
            println!(
                "community-store-check [--self-test|--require-canonical]\nRead an offline registry console dump from stdin. No database access or writes."
            );
            return Ok(());
        }
        Some("--self-test") => {
            check_record(
                ObjectType::Authentication,
                &Authentication::default().to_pickled_vec(),
                true,
            )?;
            assert!(check_record(ObjectType::Authentication, &[0, 1], true).is_err());
            assert_eq!(escaped(r"s\x00\x0f")?, b"s\x00\x0f");
            assert!(escaped(r"\xzz").is_err());
            println!("Community decoder self-test passed.");
            return Ok(());
        }
        Some("--require-canonical") => canonical = true,
        Some(_) => return Err("Unknown argument".into()),
        None => {}
    }
    let mut checked = 0;
    let mut failed = 0;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let Some((key, value)) = line.split_once(" : ") else {
            continue;
        };
        if !key.starts_with('s') && !key.starts_with('d') {
            continue;
        }
        let key = escaped(key)?;
        if key.len() != 11 {
            return Err("Unexpected registry key length".into());
        }
        let type_id = u16::from_be_bytes([key[1], key[2]]);
        let Some(object_type) = ObjectType::from_id(type_id) else {
            eprintln!("Unsupported object type {type_id}; archive and review before migration.");
            failed += 1;
            continue;
        };
        checked += 1;
        if let Err(error) = check_record(object_type, &escaped(value)?, canonical) {
            // Values can contain credentials. Only print the public type name.
            eprintln!("{}: {error}", object_type.as_str());
            failed += 1;
        }
    }
    println!("Community registry check: {checked} records examined, {failed} failures.");
    if checked == 0 || failed != 0 {
        return Err("Registry compatibility check failed".into());
    }
    Ok(())
}
