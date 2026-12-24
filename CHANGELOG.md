# Changelog

Notable project changes are recorded here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.5] - 2026-12-24

### Changed

- Name ncdents, LLC. as the copyright owner.
- Update serde to 1.0.230.

## [0.1.4] - 2026-12-11

### Security

- Update serde_json to 1.0.157, resolving RUSTSEC-2026-0649 and RUSTSEC-2026-0650.

### Changed

- The release workflow can now be started manually from `main` with a version input. It creates the release tag on the exact commit it built.

## [0.1.3] - 2026-10-31

### Changed

- Updated `serde_json` from 1.0.151 to 1.0.154.
- Updated the `embed-resource` build dependency from 3.0.11 to 3.0.12.
- Updated the release workflow's `actions/upload-artifact` from 7.0.1 to 7.0.2.

There are no changes to registry discovery, backup compatibility, fix values, restore validation, or elevation behavior in this release.

## [0.1.2] - 2026-09-01

### Added

- Added a subtle, clickable GitHub Sponsors link to the bottom-right of the application window.
- Added Scoop installation instructions for the project-owned `shoon/scoop-bucket`.
- Added an application screenshot and expanded guidance for recognizing the Realtek audio fade symptom.

### Changed

- Clarified copyright ownership and third-party trademark attribution.

There are no changes to registry discovery, backup compatibility, fix values, restore validation, or elevation behavior in this release.

## [0.1.1] - 2026-08-25

### Changed

- Updated `sha2` from 0.10.9 to 0.11.0 while preserving Rust 1.85 compatibility.
- Added native GitHub Sponsors metadata, a README badge, and a support section.

There are no changes to registry discovery, backup compatibility, fix values, restore validation, or elevation behavior in this release.

## [0.1.0] - 2026-08-25

### Added

- Windows GUI for scanning one or many Realtek audio registry entries.
- Automatic backups before applying the power-management workaround.
- Restore from the latest backup or a user-selected backup.
- Advanced operation log with registry paths, values, and backup locations.
- Strict backup schema, content fingerprinting, path validation, and write verification.
- Narrow elevated helper with rollback on partial failure.
- Embedded application icon and Windows Common Controls manifest.
- Portable Windows x64 release packaging and checksums.

[Unreleased]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.5...HEAD
[0.1.5]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.4...v0.1.5
[0.1.4]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.3...v0.1.4
[0.1.3]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/shoon/audio-fade-fixer/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/shoon/audio-fade-fixer/releases/tag/v0.1.0
