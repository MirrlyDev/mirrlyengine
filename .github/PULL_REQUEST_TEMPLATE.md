# Pull Request

## Summary
- What was changed:
- Related issue (if any):

## Platforms Tested
- [ ] Windows (`x86_64-pc-windows-msvc`)
- [ ] Linux (`x86_64-unknown-linux-gnu`)
- [ ] macOS / iOS (`aarch64-apple-*`)
- [ ] Android (`cargo-ndk`, 16 KiB `LOAD` check)

## Checklist
- [ ] `include/mirrlyengine.h` compiles with `-Werror` / `/WX` and matches `src/lib.rs` exports
- [ ] `cargo test --locked --all-features` passes
- [ ] No hardcoded secrets, local paths, or anti-tamper guards added
- [ ] Contributions comply with GPLv3
