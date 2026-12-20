// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end behavior of parsers generated for an external consumer.

mod fixtures;

use fixtures::*;
use test_with_tracing::test;
use vmm_cli::KeyValueFields;

const DEFAULT_QUEUES: u16 = 4;
const POLICY_PRESENT: u8 = 8;
const POLICY_ABSENT: u8 = 3;
const SAMPLE_SIZE_4K: u64 = 4096;
const SAMPLE_SIZE_512: u64 = 512;

const EXPECTED_DISK_KEYS: &[&str] = &[
    "size",
    "count",
    "label",
    "serial",
    "readonly",
    "cache",
    "policy",
    "mem",
    "host-file",
    "raw_device",
];

const NUMERIC_REJECT_CASES: &[(&str, &str)] = &[
    (
        "disk0,size=18446744073709551616",
        "invalid value for option 'size': number too large to fit in target type",
    ),
    (
        "disk0,size=1,count=65536",
        "invalid value for option 'count': number too large to fit in target type",
    ),
    (
        "disk0,size=1,raw_device=65536",
        "invalid value for option 'raw_device': number too large to fit in target type",
    ),
    ("disk0,size", "option 'size' requires a value"),
    ("disk0,size=", "option 'size' requires a value"),
    ("disk0,size=1,count=", "option 'count' requires a value"),
    ("disk0,size=1,serial=", "option 'serial' requires a value"),
    (
        "disk0,size=1,raw_device=",
        "option 'raw_device' requires a value after '='",
    ),
];

const REJECTED_FLAT_CASES: &[(&str, &str, &str)] = &[
    ("size", "8192", "duplicate option 'size'"),
    ("serial", "replacement", "duplicate option 'serial'"),
    ("cache", "on", "duplicate flag 'cache'"),
    (
        "count",
        "65536",
        "invalid value for option 'count': number too large to fit in target type",
    ),
];

fn default_common(size: u64) -> Common {
    Common {
        size,
        queues: DEFAULT_QUEUES,
        label: String::new(),
        serial: None,
        readonly: false,
        cache: None,
        policy: POLICY_ABSENT,
    }
}

// Test: Parse a positional disk path with nested, renamed, and flag keys.
// Expected: Every supplied value reaches its field, including explicit false
//       and mapped present flag values.
#[test]
fn positional_flattened_values_and_flags_are_preserved() {
    let disk: Disk =
        "disk0,size=4096,count=7,label=backup,serial=abc,readonly,cache=off,policy,host-file=image"
            .parse()
            .unwrap();
    assert_eq!(
        disk,
        Disk {
            path: "disk0".into(),
            common: Common {
                size: SAMPLE_SIZE_4K,
                queues: 7,
                label: "backup".into(),
                serial: Some("abc".into()),
                readonly: true,
                cache: Some(false),
                policy: POLICY_PRESENT,
            },
            backend: Backend::File("image".into()),
        }
    );
}

// Test: Omit defaulted, optional, and flag keys while passing required size.
// Expected: Nested parsers apply declared defaults, None for absent options,
//       and the unit default backend.
#[test]
fn nested_defaults_and_absent_flags_are_applied() {
    let disk: Disk = "disk0,size=512".parse().unwrap();
    let expected = default_common(SAMPLE_SIZE_512);
    assert_eq!(disk.path, "disk0");
    assert_eq!(disk.common, expected);
    assert_eq!(disk.backend, Backend::Memory);
    let flattened: FlatOnly = "size=512".parse().unwrap();
    assert_eq!(flattened.common, expected);
    assert_eq!("".parse::<Empty>().unwrap(), Empty {});
    assert!("unknown=1".parse::<Empty>().is_err());
}

// Test: Select an optional-value group key with/without value and required
//       group variants.
// Expected: Omitted optional values stay None; explicit values and required
//       choices survive, while missing required groups error.
#[test]
fn group_payloads_and_required_choices_are_preserved() {
    for (argument, expected) in [("raw_device", None), ("raw_device=17", Some(17))] {
        let disk: Disk = format!("disk0,size=512,{argument}").parse().unwrap();
        assert_eq!(disk.backend, Backend::RawDevice(expected));
    }
    assert_eq!("uefi".parse::<RequiredBoot>().unwrap().boot, Boot::Uefi);
    assert_eq!(
        "grub=boot.cfg".parse::<RequiredBoot>().unwrap().boot,
        Boot::Grub("boot.cfg".into())
    );
    let error = "".parse::<RequiredBoot>().unwrap_err();
    assert_eq!(error.to_string(), "one of 'uefi', 'grub' is required");
}

// Test: Supply duplicate, unknown, missing, malformed, or exclusive options.
// Expected: Invalid input is rejected rather than overwritten or defaulted.
#[test]
fn invalid_user_input_is_rejected() {
    for text in [
        "",
        "disk0",
        "disk0,size=1,size=2",
        "disk0,size=bad",
        "disk0,size=1,readonly=maybe",
        "disk0,size=1,cache,cache",
        "disk0,size=1,mem,host-file=image",
        "disk0,size=1,mem=value",
        "disk0,size=1,raw_device=invalid",
        "disk0,size=1,unknown=value",
        "disk0,size=1,queues=7",
    ] {
        assert!(
            text.parse::<Disk>().is_err(),
            "unexpectedly accepted {text:?}"
        );
    }
    assert!("size=1,unknown=2".parse::<FlatOnly>().is_err());
}

// Test: Read nested completion keys and help text from the generated trait.
// Expected: Flattening preserves key order, renames, snake case, and trimmed
//       multiline doc comments.
#[test]
fn completion_metadata_matches_the_accepted_option_names() {
    let mut keys = Vec::new();
    Disk::append_keys(&mut keys);
    assert_eq!(keys, EXPECTED_DISK_KEYS);
    let options = Disk::options();
    assert_eq!(
        options.iter().map(|option| option.key).collect::<Vec<_>>(),
        EXPECTED_DISK_KEYS
    );
    assert_eq!(options[0].help, "Required byte size.");
    assert_eq!(
        options[4].help,
        "Allow read-only access.\nNever writes guest data."
    );
    assert_eq!(options[7].help, "Use guest memory.");
    assert_eq!(options[1].help, "");
}

// Test: Append generated keys and options onto pre-populated vectors.
// Expected: Existing parent entries remain at index zero before child items.
#[test]
fn completion_append_preserves_existing_prefix() {
    let mut appended_keys = vec!["outer"];
    Disk::append_keys(&mut appended_keys);
    assert_eq!(appended_keys[0], "outer");
    assert_eq!(&appended_keys[1..], EXPECTED_DISK_KEYS);
    let prefix = vmm_cli::KeyValueOption {
        key: "outer",
        help: "Parent option.",
    };
    let mut appended_options = vec![prefix];
    Disk::append_options(&mut appended_options);
    assert_eq!(appended_options[0], prefix);
    assert_eq!(&appended_options[1..], Disk::options());
}

// Test: Parse paths and scalar/group values containing extra equals signs.
// Expected: Positional token stays verbatim, only the first equals separates
//       each key, and explicit off selects the mapped absent value.
#[test]
fn generated_parser_preserves_equals_inside_user_values() {
    let disk: Disk = concat!(
        "disk=nightly.raw,size=4096,label=mode=rw,serial==token==,",
        "host-file=backing=2026.raw,readonly=off,cache=off,policy=off"
    )
    .parse()
    .unwrap();
    assert_eq!(
        disk,
        Disk {
            path: "disk=nightly.raw".into(),
            common: Common {
                size: SAMPLE_SIZE_4K,
                queues: DEFAULT_QUEUES,
                label: "mode=rw".into(),
                serial: Some("=token==".into()),
                readonly: false,
                cache: Some(false),
                policy: POLICY_ABSENT,
            },
            backend: Backend::File("backing=2026.raw".into()),
        }
    );
}

// Test: Parse zero and maximum scalar and optional-group integer values.
// Expected: Full u64 and u16 widths survive parsing without truncation.
#[test]
fn numeric_boundaries_preserve_full_widths() {
    for (input, size, queues, raw_device) in [
        ("disk0,size=0,count=0,raw_device=0", 0, 0, 0),
        (
            "disk0,size=18446744073709551615,count=65535,raw_device=65535",
            u64::MAX,
            u16::MAX,
            u16::MAX,
        ),
    ] {
        let mut common = default_common(size);
        common.queues = queues;
        assert_eq!(
            input.parse::<Disk>().unwrap(),
            Disk {
                path: "disk0".into(),
                common,
                backend: Backend::RawDevice(Some(raw_device)),
            }
        );
    }
}

// Test: Supply overflowing integers, absent values, and empty value strings.
// Expected: Each malformed scalar or group input fails with its exact error.
#[test]
fn numeric_overflows_and_missing_values_are_rejected() {
    for &(input, message) in NUMERIC_REJECT_CASES {
        assert_eq!(input.parse::<Disk>().unwrap_err().to_string(), message);
    }
}

// Test: Apply each toggle spelling to bool, tri-state, and mapped flags.
// Expected: Bare and on select presence, off selects absence, others fail.
#[test]
fn flag_spellings_apply_all_three_field_modes() {
    for (suffix, enabled) in [("", true), ("=on", true), ("=off", false)] {
        let input = format!("size=512,readonly{suffix},cache{suffix},policy{suffix}");
        let mut expected = default_common(SAMPLE_SIZE_512);
        expected.readonly = enabled;
        expected.cache = Some(enabled);
        expected.policy = if enabled {
            POLICY_PRESENT
        } else {
            POLICY_ABSENT
        };
        assert_eq!(input.parse::<Common>().unwrap(), expected);
    }
    for key in ["readonly", "cache", "policy"] {
        for value in ["", "true", "ON"] {
            assert_eq!(
                format!("size=512,{key}={value}")
                    .parse::<Common>()
                    .unwrap_err()
                    .to_string(),
                format!("flag '{key}' expects no value, 'on', or 'off', got '{value}'")
            );
        }
    }
}

// Test: Continue feeding a flattened accumulator after unknown/rejected keys.
// Expected: Rejected duplicates and overflows keep accepted values intact.
#[test]
fn rejected_flat_tokens_preserve_accepted_values() {
    let mut accum = <FlatOnly as KeyValueFields>::Accum::default();
    assert!(FlatOnly::accept(&mut accum, "size", Some("4096")).unwrap());
    assert!(FlatOnly::accept(&mut accum, "serial", Some("first=token")).unwrap());
    assert!(FlatOnly::accept(&mut accum, "cache", Some("off")).unwrap());
    assert!(!FlatOnly::accept(&mut accum, "unknown", Some("ignored")).unwrap());
    for &(key, value, message) in REJECTED_FLAT_CASES {
        assert_eq!(
            FlatOnly::accept(&mut accum, key, Some(value))
                .unwrap_err()
                .to_string(),
            message
        );
    }
    assert!(FlatOnly::accept(&mut accum, "count", Some("9")).unwrap());
    let mut expected = default_common(SAMPLE_SIZE_4K);
    expected.queues = 9;
    expected.serial = Some("first=token".into());
    expected.cache = Some(false);
    assert_eq!(
        FlatOnly::finish(accum).unwrap(),
        FlatOnly { common: expected }
    );
}

// Test: Feed unknown and conflicting variants into a group accumulator.
// Expected: Unmatched keys return false, conflicting variants fail, and the
//       first accepted variant survives finish.
#[test]
fn rejected_group_tokens_preserve_accepted_variant() {
    let mut backend = <Backend as KeyValueFields>::Accum::default();
    assert!(Backend::accept(&mut backend, "host-file", Some("first=image")).unwrap());
    assert!(!Backend::accept(&mut backend, "size", Some("512")).unwrap());
    let conflict = "only one of 'mem', 'host-file', 'raw_device' may be specified";
    for (key, value) in [("mem", None), ("host-file", Some("replacement"))] {
        assert_eq!(
            Backend::accept(&mut backend, key, value)
                .unwrap_err()
                .to_string(),
            conflict
        );
    }
    assert_eq!(
        Backend::finish(backend).unwrap(),
        Backend::File("first=image".into())
    );
}
