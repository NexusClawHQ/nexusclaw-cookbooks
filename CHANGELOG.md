# Changelog — nexusclaw-cookbooks

All notable changes to `nexusclaw-cookbooks` are documented in this file.

## [1.1.0] - 2026-12-29

### Highlights

- Packaged all 5 end-to-end enterprise AI governance cookbooks with locally vendored zero-dependency SDKs under vendor/.
- Zero parent monorepo path references; Java 17 cookbook compiles vendored SDK sources from scratch with -Xlint:all -Werror and executes under -ea.
- Verified 5/5 standalone cookbooks passing inside an isolated clean-room temp directory.

### Governance & Supply Chain

- Apache-2.0 licensed with zero external runtime dependencies.
- Clean-room isolated tarball verification passed with SHA-256 checksum manifest.
