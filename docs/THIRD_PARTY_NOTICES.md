# Third-Party Open-Source Notices — Dylib Studio Ultimate

This project integrates genuine upstream open-source components. All copyright and license obligations must be preserved when distributing binaries or source archives.

1. **Capstone Engine** (`5.0.9`, commit `022575848782a4801fd150fdbc927effcbca0864`)
   - Upstream: https://github.com/capstone-engine/capstone
   - License: BSD-3-Clause (see `third_party/capstone/LICENSE.TXT`)

2. **Keystone Engine** (`0.9.2`, commit `dc7932ef2b2c4a793836caec6ecab485005139d6`)
   - Upstream: https://github.com/keystone-engine/keystone
   - License: GPL-2.0-only (see `third_party/keystone/COPYING`)
   - Compliance Note: Because Keystone is GPL-2.0-only, any binary distribution linking `libkeystone.a` must comply with GPL-2.0 source-availability terms (or swap Keystone out for an Apache-2.0 LLVM MC assembler component for App Store distribution).

3. **LIEF (Library to Instrument Executable Formats)** (`1.0.0`, commit `d05b3499b6934137e917c009a4df0a9dc8cb11c5`)
   - Upstream: https://github.com/lief-project/LIEF
   - License: Apache-2.0 (see `third_party/LIEF/LICENSE`)

4. **Rizin** (`v0.9.1`, commit `c3a90e9226d977f58f4e9c75f78fa6b07afe13c7`)
   - Upstream: https://github.com/rizinorg/rizin
   - License: LGPL-3.0-only (see `third_party/rizin/COPYING.LESSER`)

5. **rz-ghidra & Native Ghidra C++ Decompiler / SLEIGH** (`v0.9.0`, commit `999df7b8e78919b75a330b4710acaf8f956f65cc`; Ghidra submodule `3e5d774389b3c4ff1c089ddf822f071c10f548a8`; pugixml `fdf02957533645069bbea7cd2ed85a3014b42cf3`)
   - Upstream: https://github.com/rizinorg/rz-ghidra and https://github.com/NationalSecurityAgency/ghidra
   - Licenses: LGPL-3.0-only (`rz-ghidra`), Apache-2.0 (NSA Ghidra Decompiler & SLEIGH), MIT (`pugixml`)

6. **OpenSSL**, **libsodium**, **SQLite3**, **zlib**, **Zstandard**, **LZ4**, **XZ Utils (liblzma)**, **libarchive**
   - Licenses: Apache-2.0, ISC, Public Domain, Zlib, BSD-2-Clause/BSD-3-Clause
