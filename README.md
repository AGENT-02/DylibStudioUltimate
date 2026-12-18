# Dylib Studio Ultimate 1.2.0 • iOS engineering preview

## Getting the iPhone app

Open [Application Builder runs](https://github.com/AGENT-02/DylibStudioUltimate/actions/workflows/ios-build.yml?query=branch%3Anative-offline) and choose a successful run for native-offline. Download **DylibStudioUltimate-IPA** and extract the GitHub ZIP once. The file inside is **DylibStudioUltimate.ipa**. Sign that file before installing. StudioCore-v1 contains developer libraries only.

Engine Builder runs separately and compiles the native libraries for ARM64 device and simulator. The [pinned build](https://github.com/AGENT-02/DylibStudioUltimate/actions/runs/50348505327) records actual upstream revisions. The engine builder fetches sources including llama.cpp HEAD, so rebuilding can change its inputs. Review the resolved revisions before updating the pin. Application Builder retrieves only the precompiled archive specified by Offline/engine.lock. It checks the ZIP digest, inner checksums, public header and architecture before linking. GitHub artifacts expire. Keep a copy of the verified engine ZIP.

For an offline application build on an Apple Silicon Mac with Xcode 26 and an installed iPhone simulator, put the downloaded engine ZIP at StudioCore.zip in the checkout and run

```sh
source Offline/engine.lock
echo "$sha256  StudioCore.zip" | shasum -a 256 -c - &&
unzip -q StudioCore.zip -d engine &&
bash Offline/build.sh
```

The app targets iOS 18.5 or later because individual objects exceed the engine manifest’s baseline. A local link copy scopes six libsodium symbols to avoid collisions with Rizin. The engine archive and executable instructions are unchanged by this namespacing.

Only Offline/ is the application for this branch. The older UI and historical project documents do not describe this build. Use authorized copies. Documents are visible in Files even with the optional app lock enabled. The IPA is unsigned. Installation, ESign, real Files providers, available model languages, device memory and physical iOS 27.0.1 behavior need device testing.

## Editing

Tap Open one file and select an item. For multiple resources use Import multiple files or Import folder. If a document provider stalls, copy the file to On My iPhone → Dylib Studio and tap Refresh local files. For ZIP and IPA files open an extractable member. Tap Edit strings, search the actual text, select an occurrence and enter a replacement. Framework folders open their matching executable first. The editor creates a separate framework copy and preserves adjacent resources. Try “Replace menu title with Settings” or “غير عنوان القائمة إلى الإعدادات”. Validate the preview and approve a copy. Share the selected version. For supported member edits use Rebuild a copy and re-sign the package.

## Scope matrix

| Area | Implemented paths | Remaining limits |
|---|---|---|
| Native engines | ARM64 XCFramework, Rizin, rz-ghidra, bundled AArch64 SLEIGH specifications, LIEF, Capstone, Keystone, crypto, archives, llama.cpp | No Tree-sitter or YARA integration. Linked components are not all exposed or independently certified |
| Files | Single, batch and folder import, security scopes, copy coordination, local refresh and share sheet | Real provider and ESign tests outstanding |
| Metadata | Bounded Mach-O and FAT preview, engine reports for Mach-O, Objective-C, Swift, strings, entropy and crypto | Not a full validator. Complex fixups, pointer authentication, stripped metadata and obfuscated targets may be unresolved |
| Analysis | Quick, Deep and Maximum discovery, per-function Ghidra output, assembly, annotated output, available IR, cross-reference and graph data | Graphs are textual. No verified source equivalence, complete Swift reconstruction or autonomous semantic proof |
| Recovery | ZIP of analysis and discovered function views, manifest with unresolved entries | Coverage and confidence unmeasured. No buildable Xcode or Theos project claim |
| Assistant | Deterministic Arabic and English commands, optional Apple on-device extraction and explanation, optional imported GGUF text weights with supplied SHA-256, manual approval | No bundled model weights, remote model store, general autonomous agent, or tested model quality |
| Vision | OCR selection, screenshot crop, perceptual hash and available Vision feature distance for up to 50 images | Manual selection. No automatic proof that the app displays a given resource |
| Text | ARM64 and ARM64e __cstring and __ustring in thin and FAT32 images, recognized CFString lengths, top-level JSON and plist labels, strings dictionaries and reserved __DATA,__ui_title fields | Ordinary literals support equal or shorter encoded data. Byte CFStrings require ASCII. Longer text needs reserved capacity or a structured resource. Shared uses and unrecognized references require manual checks. No general relocation, selector edits or automatic translation |
| Resources | Matching-dimension and alpha PNG/JPEG copies, accentColor picker, verified simple ZIP32 resource replacement | No CAR editing, encrypted packages, ZIP64, descriptor-based repacking, automatic signature repair or WebP writing |
| Professional tools | Byte preview and search, assembly round-trip preview, binary and archive comparison, crash analysis, report search | No executable hex/assembly patching, general dependency rewriting or automatic migration |
| Crypto | SHA-256, AES-GCM, ChaCha20-Poly1305, bounded decoding chain and crypto indicators | Key required. No universal decryption, RSA editor, automatic key recovery or DRM features |
| Workspace | Three detail levels, RTL controls, app lock, separate copies, session undo/redo and latest saved chain | Some diagnostics English only. No complete project database, persistent archive association or cloud backup |
| Tests | See each run’s results.txt for exact passes and failures. Includes controlled Apple ARM64 and ARM64e binaries and resource fixtures | Fixture coverage does not demonstrate accuracy on arbitrary binaries. No device benchmark |

### Images and URLs

Open **Images & URLs** after importing the binary, framework folder, IPA or ZIP. Choose an image, pick a replacement from Photos or Files, check the center crop and save a new copy. The URL tab handles standalone HTTP and HTTPS values in supported string literals and top-level plist, JSON and strings dictionaries. Validation is local and never contacts the endpoint. Shared values can affect multiple screens.

Supported embedded images include complete PNG and JPEG streams in selected regular data sections and recognized Base64 literals. Replacements must fit the original storage. Separate files can grow. Image metadata and exact compression settings may change. Catalog scanning is limited to 256 MiB of input and 1,000 results. Compiled asset catalogs, arbitrary compressed assets and constructed URLs are outside this workflow.
