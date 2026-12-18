# Dylib Studio Ultimate • Native preview

This branch builds Offline/ with the installed Xcode compiler, Apple SDKs and system zlib. Run `bash Offline/build.sh` from the repository root on a Mac with an installed iPhone simulator. The Actions workflow uses checkout and artifact transport. The compilation and tests require no network, package manager or downloaded engine. The old Xcode project, docs, scripts and native library are historical sources outside this build. Only the existing Info.plist template is reused. Do not run legacy dependency scripts for this edition.

The unsigned Payload bundle needs signing before installation. Review the relevant Actions run for actual test results. Use disposable authorized copies. Imported data and versions are in the app's Documents folder, visible to Files. Removing the app can remove these files.

## Workflow

Tap Open one file for a single binary. Tap the file directly. For batch selection use Import multiple files. Alternatively copy files to On My iPhone → Dylib Studio and tap Refresh local files. Use Import folder for accessible framework directories. Allow the provider to finish copying. Search the local list to reopen a copy. For IPA or ZIP, browse members and select one to save a separate file. For PNG/JPEG, choose a replacement with matching pixel dimensions and confirm its preview. Share current copy exports the selected individual version. Changes to extracted files do not modify their parent archive.

## Implementation matrix

| Area | Available | Limits and outstanding work |
|---|---|---|
| Build | iOS 16+ arm64 and simulator compile scripts, CI artifact, test log and SHA-256 | Device signing, installation, ESign and iOS 27.0.1 unverified |
| Import | Files multi-select, security scope, coordinated copies, folder browsing, batch copy | Real iCloud, provider delays and package picker behavior need device testing. No inbox extension |
| Binary | mappedIfSafe, little-endian Mach-O 64, FAT32 big-endian tables, segment/section ranges, dependency names, first 256 symbols per table | No full validator, entitlement decoding, signature verification, relocation, fixup, export, function start or pointer decoding. Linkedit locations only |
| Language | Raw names | No Objective-C or Swift metadata recovery, demangling, type reconstruction |
| Analysis | First 2048 text instructions across slices, ADD immediate register expression, B/BL target, NOP, RET, RETAB, PACIASP. Other words explicitly unresolved | No function recovery, SSA, CFG, call graph, data flow, symbolic reasoning, high-level decompiler, analysis depth selection or comprehensive semantic benchmark. A single compiled C fixture checks ADD and RET |
| Crypto | File entropy, SHA-256, AES-GCM and ChaCha20-Poly1305 authenticated file copies | No crypto recognition, recursive decoding, RSA, HMAC, HKDF, deobfuscation or reports |
| Archives | ZIP32 and IPA searchable entries, stored/deflate to 64 MiB each with CRC | No encrypted members, ZIP64, full extraction, package rebuilding, gzip or other codecs |
| Editing | UTF-8 JSON, XML property lists and strings up to 2 MB, parser checks, new copies and hash verification. Hex preview up to 4 KiB | No binary writes, assembly, CFString relocation, general XML, UTF-16, visual customization or semantic validation |
| Vision | Local text recognition, feature print distances on up to 50 candidates, same-size single-frame upright PNG/JPEG replacement up to 16 MP | Manual selection. No automatic screenshot grounding, perceptual hashing, metadata preservation or package updates |
| AI | Manual tools and optional on-device Foundation Models report explanation with SDK 26+ | No general natural language assistant or tool calling. Model accuracy untested |
| Source export | None | No recovered project, function manifests, buildability checks or migration |
| Workspace | Documents, session undo/redo for saved versions until another file is opened, Files sharing | No SQLite, backup service, crash matching, diff, semantic search, Face ID, cancellation, resume or persistent history links |
| Interface | Three detail levels, system light/dark, purple tint, English and Arabic controls, RTL and LTR inspection, save feedback | Some diagnostics English only. No custom Liquid Glass, syntax editor, or verified layout matrix |
| Testing | C++ sanitizer suite and simulator self-test in build script | No physical device, model, OCR accuracy, provider UI or end-to-end signing tests |
