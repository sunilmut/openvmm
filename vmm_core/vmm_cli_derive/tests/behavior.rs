// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! End-to-end behavior of parsers generated for an external consumer.

mod fixtures;

use fixtures::*;
use test_with_tracing::test;
use vmm_cli::KeyValueFields;

// Test: Parse a positional disk path with nested keys, renamed values and all flag modes.
// Expected: Every supplied value reaches its field, including explicit false and mapped flags.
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
                size: 4096,
                queues: 7,
                label: "backup".into(),
                serial: Some("abc".into()),
                readonly: true,
                cache: Some(false),
                policy: 8,
            },
            backend: Backend::File("image".into()),
        }
    );
}

// Test: Omit defaulted, optional and flag keys while supplying the required scalar.
// Expected: Nested parsers use declared defaults, None for absent options and the unit backend.
#[test]
fn nested_defaults_and_absent_flags_are_applied() {
    let disk: Disk = "disk0,size=512".parse().unwrap();
    let expected = Common {
        size: 512,
        queues: 4,
        label: String::new(),
        serial: None,
        readonly: false,
        cache: None,
        policy: 3,
    };
    assert_eq!(disk.path, "disk0");
    assert_eq!(disk.common, expected);
    assert_eq!(disk.backend, Backend::Memory);
    let flattened: FlatOnly = "size=512".parse().unwrap();
    assert_eq!(flattened.common, expected);
    assert_eq!("".parse::<Empty>().unwrap(), Empty {});
    assert!("unknown=1".parse::<Empty>().is_err());
}

// Test: Select an optional-value group key with and without its value, or a required group.
// Expected: Omitted optional values remain None; explicit values and required choices survive.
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

// Test: Supply duplicate, unknown, missing, malformed or mutually exclusive option values.
// Expected: Invalid input is rejected rather than overwritten, defaulted or partially accepted.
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

// Test: Read nested completion keys and help text from the generated public trait.
// Expected: Flattening preserves key order, renames, snake case and trimmed multiline docs.
#[test]
fn completion_metadata_matches_the_accepted_option_names() {
    let expected = [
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
    let mut keys = Vec::new();
    Disk::append_keys(&mut keys);
    assert_eq!(keys, expected);
    let options = Disk::options();
    assert_eq!(
        options.iter().map(|option| option.key).collect::<Vec<_>>(),
        expected
    );
    assert_eq!(options[0].help, "Required byte size.");
    assert_eq!(
        options[4].help,
        "Allow read-only access.\nNever writes guest data."
    );
    assert_eq!(options[7].help, "Use guest memory.");
    assert_eq!(options[1].help, "");
    let mut appended_keys = vec!["outer"];
    Disk::append_keys(&mut appended_keys);
    assert_eq!(appended_keys[0], "outer");
    assert_eq!(&appended_keys[1..], expected);
    let prefix = vmm_cli::KeyValueOption {
        key: "outer",
        help: "Parent option.",
    };
    let mut appended_options = vec![prefix];
    Disk::append_options(&mut appended_options);
    assert_eq!(appended_options[0], prefix);
    assert_eq!(&appended_options[1..], options);
}

// Test: Parse paths and scalar/group values containing additional equals signs.
// Expected: The positional token stays verbatim, only the first option equals sign
//       separates its key, and explicit off still selects the mapped absent value.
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
                size: 4096,
                queues: 4,
                label: "mode=rw".into(),
                serial: Some("=token==".into()),
                readonly: false,
                cache: Some(false),
                policy: 3,
            },
            backend: Backend::File("backing=2026.raw".into()),
        }
    );
}

// Test: Parse zero and maximum scalar/optional-group values through a flattened parser.
// Expected: Values retain their full widths; overflows, absent and empty values fail.
#[test]
fn numeric_boundaries_and_missing_values_are_not_defaulted() {
    for (input, size, queues, raw_device) in [
        ("disk0,size=0,count=0,raw_device=0", 0, 0, 0),
        (
            "disk0,size=18446744073709551615,count=65535,raw_device=65535",
            u64::MAX,
            u16::MAX,
            u16::MAX,
        ),
    ] {
        assert_eq!(
            input.parse::<Disk>().unwrap(),
            Disk {
                path: "disk0".into(),
                common: Common {
                    size,
                    queues,
                    label: String::new(),
                    serial: None,
                    readonly: false,
                    cache: None,
                    policy: 3,
                },
                backend: Backend::RawDevice(Some(raw_device)),
            }
        );
    }
    for (input, message) in [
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
    ] {
        assert_eq!(input.parse::<Disk>().unwrap_err().to_string(), message);
    }
}

// Test: Apply each documented toggle spelling to boolean, tri-state and mapped flags.
// Expected: Bare/on select presence, off selects absence, and other spellings fail.
#[test]
fn flag_spellings_apply_all_three_field_modes() {
    for (suffix, enabled) in [("", true), ("=on", true), ("=off", false)] {
        let input = format!("size=512,readonly{suffix},cache{suffix},policy{suffix}");
        assert_eq!(
            input.parse::<Common>().unwrap(),
            Common {
                size: 512,
                queues: 4,
                label: String::new(),
                serial: None,
                readonly: enabled,
                cache: Some(enabled),
                policy: if enabled { 8 } else { 3 },
            }
        );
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

// Test: Continue using a public flattened accumulator after unknown and rejected keys.
// Expected: Errors preserve accepted scalar, flag and group values and sibling fields.
#[test]
fn rejected_tokens_preserve_previously_accepted_values() {
    let mut accum = <FlatOnly as KeyValueFields>::Accum::default();
    assert!(FlatOnly::accept(&mut accum, "size", Some("4096")).unwrap());
    assert!(FlatOnly::accept(&mut accum, "serial", Some("first=token")).unwrap());
    assert!(FlatOnly::accept(&mut accum, "cache", Some("off")).unwrap());
    assert!(!FlatOnly::accept(&mut accum, "unknown", Some("ignored")).unwrap());
    for (key, value, message) in [
        ("size", "8192", "duplicate option 'size'"),
        ("serial", "replacement", "duplicate option 'serial'"),
        ("cache", "on", "duplicate flag 'cache'"),
        (
            "count",
            "65536",
            "invalid value for option 'count': number too large to fit in target type",
        ),
    ] {
        assert_eq!(
            FlatOnly::accept(&mut accum, key, Some(value))
                .unwrap_err()
                .to_string(),
            message
        );
    }
    assert!(FlatOnly::accept(&mut accum, "count", Some("9")).unwrap());
    assert_eq!(
        FlatOnly::finish(accum).unwrap(),
        FlatOnly {
            common: Common {
                size: 4096,
                queues: 9,
                label: String::new(),
                serial: Some("first=token".into()),
                readonly: false,
                cache: Some(false),
                policy: 3,
            },
        }
    );

    let mut backend = <Backend as KeyValueFields>::Accum::default();
    assert!(Backend::accept(&mut backend, "host-file", Some("first=image")).unwrap());
    assert!(!Backend::accept(&mut backend, "size", Some("512")).unwrap());
    assert_eq!(
        Backend::accept(&mut backend, "mem", None)
            .unwrap_err()
            .to_string(),
        "only one of 'mem', 'host-file', 'raw_device' may be specified"
    );
    assert_eq!(
        Backend::accept(&mut backend, "host-file", Some("replacement"))
            .unwrap_err()
            .to_string(),
        "only one of 'mem', 'host-file', 'raw_device' may be specified"
    );
    assert_eq!(
        Backend::finish(backend).unwrap(),
        Backend::File("first=image".into())
    );
}
