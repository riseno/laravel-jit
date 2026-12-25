//! The README's provider and test are the ones the tests run, so the code it tells developers to
//! copy compiles and works.

/// The README's Rust block that contains `needle`, without its imports and test attribute.
fn block(needle: &str) -> Vec<&'static str> {
    let block = include_str!("../README.md")
        .split("```rust\n")
        .skip(1)
        .map(|block| block.split_once("```").expect("the block ends").0)
        .find(|block| block.contains(needle))
        .unwrap_or_else(|| panic!("the README has no block with `{needle}`"));
    block
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("use ") && !line.starts_with("#[laravel::test"))
        .skip_while(|line| line.is_empty())
        .collect()
}

#[test]
fn the_readme_code_is_tested() {
    for (needle, tests) in [
        ("impl Provider for Gitea", include_str!("extend.rs")),
        (
            "fn a_hotfix_grant_gives_write_access",
            include_str!("github.rs"),
        ),
        (
            "fn a_tenants_grant_goes_to_their_gitlab",
            include_str!("runtime.rs"),
        ),
    ] {
        let lines = block(needle);
        let tested: Vec<&str> = tests.lines().map(str::trim).collect();
        assert!(
            tested.windows(lines.len()).any(|window| window == lines),
            "the tests lack the README's `{needle}` block:\n{}",
            lines.join("\n")
        );
    }
}
