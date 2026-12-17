## Summary
Brief description of the change and why it is needed.

## Verification
- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --workspace --all-targets -- -D warnings`
- [ ] `cargo test --workspace`
- [ ] `cargo tree -p nybble-app` contains no `wgpu` dependency in default build
- [ ] `python3 scripts/render-manifests.py --check`
- [ ] `./target/release/nybble --headless-check` & `validate-schema schemas/` (if rendering/schema code changed)

## Licensing
- [ ] This change is my own work or is available under a license compatible with `MIT OR Apache-2.0`, and I submit it under the project's dual license (see `CONTRIBUTING.md`, "Licensing"). Third-party code, schemas, or assets are listed above with their source and license.
