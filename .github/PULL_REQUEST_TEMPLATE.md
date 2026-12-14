## Summary
Brief description of the change and why it is needed.

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo tree -p nybble-app` contains no `wgpu` dependency in default build
- [ ] `python3 scripts/render-manifests.py --check`
- [ ] `./target/release/nybble --headless-check` & `validate-schema schemas/` (if rendering/schema code changed)
