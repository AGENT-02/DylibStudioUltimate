set -euo pipefail
mkdir -p out
for dev in /Applications/Xcode_26*.app/Contents/Developer; do
    if [[ -d "$dev" ]]; then export DEVELOPER_DIR="$dev"; fi
done
xcodebuild -version
engine=${STUDIO_ENGINE:-engine}
(cd "$engine" && shasum -a 256 -c SHA256SUMS)
cp "$engine/manifest.json" "$engine/revisions.txt" out/
cp "$engine/SHA256SUMS" out/EngineChecksums
c++ -std=c++17 -Wall -Wextra -fsanitize=address,undefined Offline/test.cpp -lz -o /tmp/test
/tmp/test
for sdk in ${1:-iphoneos iphonesimulator}; do
  target=arm64-apple-ios18.5
  slice=ios-arm64
  platform=iPhoneOS
  if [[ "$sdk" == iphoneos ]]; then
    xcrun --sdk iphoneos clang -target "$target" -O2 -c Offline/add.c -o /tmp/add.o
    c++ -std=c++17 Offline/fixture.cpp -lz -o /tmp/fixture
    /tmp/fixture /tmp/add.o
  else
    target=$target-simulator
    slice=$slice-simulator
    platform=iPhoneSimulator
  fi
  app="$sdk/Payload/Studio.app"
  mkdir -p "$app"
  dir="$engine/DylibStudioCore.xcframework/$slice"
  lib="$dir/libDylibStudioCore_merged.a"
  cmp native/include/dylib_studio_core.h "$dir/Headers/dylib_studio_core.h"
  xcrun lipo "$lib" -verify_arch arm64
  python3 Offline/isolate.py "$lib" "$sdk/StudioCore.a"
  lib="$sdk/StudioCore.a"
  xcrun ranlib "$lib"
  cp -R ios/Resources/sleigh "$app/"
  cp "$engine/manifest.json" "$engine/revisions.txt" "$app/"
  sed -e 's/$(EXECUTABLE_NAME)/Studio/g' -e 's/$(PRODUCT_NAME)/Studio/g' -e 's/$(PRODUCT_BUNDLE_IDENTIFIER)/app.dylibstudio.ultimate/g' ios/DylibStudioUltimate/Resources/Info.plist > "$app/Info.plist"
  plutil -insert MinimumOSVersion -string 18.5 "$app/Info.plist"
  plutil -insert UIDeviceFamily -json '[1,2]' "$app/Info.plist"
  plutil -replace CFBundleVersion -string 13 "$app/Info.plist"
  plutil -replace CFBundleShortVersionString -string 1.4.0 "$app/Info.plist"
  plutil -insert CFBundleDocumentTypes -json '[{"CFBundleTypeName":"Studio file","CFBundleTypeRole":"Viewer","LSHandlerRank":"Alternate","LSItemContentTypes":["public.data"]}]' "$app/Info.plist"
  plutil -insert CFBundleSupportedPlatforms -json "[\"$platform\"]" "$app/Info.plist"
  plutil -convert binary1 "$app/Info.plist"
  plutil -lint "$app/Info.plist"
  root=$(xcrun --sdk "$sdk" --show-sdk-path)
  xcrun --sdk "$sdk" clang++ -target "$target" -isysroot "$root" -std=c++17 -O2 -c Offline/Engine.cpp -o "$sdk/core.o"
  xcrun ar p "$lib" RizinPrintC.o > "$sdk/RizinPrintC.o"
  xcrun --sdk "$sdk" swiftc -swift-version 5 -parse-as-library -sdk "$root" -target "$target" -O -import-objc-header Offline/API.h Offline/*.swift "$sdk/core.o" "$sdk/RizinPrintC.o" "$lib" -lc++ -lsqlite3 -lz -lbz2 -liconv -framework Accelerate -framework Metal -framework MetalKit -framework Foundation -framework Vision -framework LocalAuthentication -framework Security -framework CoreML -o "$app/Studio"
  xcrun otool -L "$app/Studio"
  xcrun nm "$app/Studio" > "$sdk/symbols.txt"
  for symbol in _studioLiefOpen _ds_session_decompile_function_json _ds_assemble_arm64_json _ds_llm_load_model_json _ds_macho_analyze_json; do
    grep " $symbol$" "$sdk/symbols.txt"
  done
  if [[ "$sdk" == iphoneos ]]; then
    (cd iphoneos && zip -qr ../out/DylibStudioUltimate.ipa Payload)
    unzip -tq out/DylibStudioUltimate.ipa
  else
    codesign -s - --force "$app"
    id=$(xcrun simctl list devices available -j | python3 -c 'import json,sys;print(next(d["udid"] for k,v in reversed(sorted(json.load(sys.stdin)["devices"].items())) if "iOS" in k for d in v if "iPhone" in d["name"]))')
    xcrun simctl bootstatus "$id" -b
    xcrun simctl install "$id" "$app"
    dir=$(xcrun simctl get_app_container "$id" app.dylibstudio.ultimate data)
    mkdir -p "$dir/tmp"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64-apple-ios18.5 Offline/Menu.c -o "$dir/tmp/Example.dylib"
    cp "$dir/tmp/Example.dylib" "$dir/tmp/Audit.dylib"
    codesign -s - --force "$dir/tmp/Audit.dylib"
    python3 Offline/LargeFixture.py "$dir/tmp"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64-apple-ios18.5 "$dir/tmp/many.s" -Wl,-sectcreate,__DATA,__bulk,"$dir/tmp/bulk.bin" -o "$dir/tmp/Large.dylib"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64e-apple-ios18.5 Offline/Menu.c -o "$dir/tmp/ExampleE.dylib"
    mkdir -p "$dir/tmp/Ordinary.framework"
    python3 Offline/ResourceFixtures.py "$dir/tmp"
    printf preserved > "$dir/tmp/Ordinary.framework/resource.txt"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64-apple-ios18.5 -framework Foundation -include "$dir/tmp/ImageData.h" -Wl,-sectcreate,__TEXT,__images,"$dir/tmp/Icon.png" Offline/Ordinary.m -o "$dir/tmp/Ordinary.dylib"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64e-apple-ios18.5 -framework Foundation -include "$dir/tmp/ImageData.h" -Wl,-sectcreate,__TEXT,__images,"$dir/tmp/Icon.png" Offline/Ordinary.m -o "$dir/tmp/Ordinary.framework/Ordinary"
    python3 -c 'import zlib,sys;open(sys.argv[1],"wb").write(zlib.compress("خيارات إضافية".encode()))' "$dir/tmp/zlib.bin"
    for cpu in arm64 arm64e; do
      xcrun --sdk iphoneos clang -O2 -dynamiclib -target "$cpu-apple-ios18.5" -framework UIKit -framework Foundation -Wl,-sectcreate,__TEXT,__str,"$dir/tmp/zlib.bin" Offline/DeepFixture.S Offline/DeepFixture.m -o "$dir/tmp/Deep-$cpu.dylib"
      xcrun otool -tvV "$dir/tmp/Deep-$cpu.dylib" | head -120 || true
    done
    python3 - "$dir/tmp" <<'PY'
import sys,zipfile,pathlib
root=pathlib.Path(sys.argv[1])
with zipfile.ZipFile(root/'Package.ipa','w',8) as z:
    z.write(root/'Example.dylib','Payload/Fixture.app/Example.dylib')
    z.writestr('Payload/Fixture.app/menu.json',b'{"title":"Settings","site":"https://example.org"}')
    z.write(root/'Icon.png','Payload/Fixture.app/Icon.png')
PY
    xcrun simctl launch --stdout="$dir/tmp/console.log" --stderr="$dir/tmp/stderr.log" "$id" app.dylibstudio.ultimate --self-test
    for i in {1..120}; do
      if [[ -f "$dir/Documents/engine-pass" ]]; then
        cat "$dir/Documents/pass" "$dir/Documents/engine-pass"
        cp "$dir/Documents/"Recovery-*.zip out/
        exit 0
      fi
      if [[ -f "$dir/Documents/engine-fail" ]]; then break; fi
      sleep 1
    done
    tail -60 "$dir/Documents/engine-"* "$dir/tmp/"*.log || true
    exit 1
  fi
done
