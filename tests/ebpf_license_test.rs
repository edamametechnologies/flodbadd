//! The eBPF programs state one licence everywhere: the source files, the
//! subcrate's manifest and the section the kernel reads when it loads them.

use std::path::Path;

const LICENSE: &str = "MIT OR GPL-2.0-only";

fn read(path: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("ebpf/l7_ebpf_program")
        .join(path);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn sources_manifest_and_object_section_state_the_same_licence() {
    for source in ["src/l7_ebpf.c", "src/dns_ebpf.c"] {
        let text = read(source);
        assert_eq!(
            text.lines().next(),
            Some(format!("/* SPDX-License-Identifier: {LICENSE} */").as_str()),
            "{source}"
        );
        assert!(
            text.contains(r#"SEC("license") = "Dual MIT/GPL";"#),
            "{source}"
        );
    }
    assert!(read("Cargo.toml")
        .lines()
        .any(|line| line == format!("license = \"{LICENSE}\"")));
}
