## Summary

<!-- Concise summary of what this PR changes and why. -->

## Changes

- 

## Verification Checklist

- [ ] Zero `aws-lc-rs` / `nasm` in `cargo tree -e normal`
- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --workspace --all-targets --locked -- -D warnings` passes
- [ ] `RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked` passes
- [ ] `cargo test --workspace --locked` passes (100% offline, zero external network calls)
- [ ] Strict workspace lints preserved (`unsafe_code = "deny"`, `unwrap_used = "deny"`, `expect_used = "deny"`)

## Related Issues

<!-- Closes #... -->
