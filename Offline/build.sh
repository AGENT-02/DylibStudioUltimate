set -eu
mkdir -p out
for dev in /Applications/Xcode_26*.app/Contents/Developer; do
    if [[ -d "$dev" ]]; then export DEVELOPER_DIR="$dev"; fi
done
xcodebuild -version
c++ -std=c++17 -Wall -Wextra -fsanitize=address,undefined Offline/test.cpp -lz -o /tmp/test
/tmp/test
for sdk in ${1:-iphoneos iphonesimulator}; do
  if [[ "$sdk" == iphoneos ]]; then
    xcrun --sdk iphoneos clang -target arm64-apple-ios16.0 -O2 -c Offline/add.c -o /tmp/add.o
    c++ -std=c++17 Offline/fixture.cpp -lz -o /tmp/fixture
    /tmp/fixture /tmp/add.o
  fi
  arch=arm64
  target=arm64-apple-ios16.0
  if [[ "$sdk" == iphonesimulator ]]; then
    arch=$(uname -m)
    target=$arch-apple-ios16.0-simulator
  fi
  app="$sdk/Payload/Studio.app"
  mkdir -p "$app"
  sed -e 's/$(EXECUTABLE_NAME)/Studio/g' -e 's/$(PRODUCT_NAME)/Studio/g' -e 's/$(PRODUCT_BUNDLE_IDENTIFIER)/app.dylibstudio.ultimate/g' ios/DylibStudioUltimate/Resources/Info.plist > "$app/Info.plist"
  plutil -insert MinimumOSVersion -string 16.0 "$app/Info.plist"
  plutil -insert UIDeviceFamily -json '[1,2]' "$app/Info.plist"
  plutil -replace CFBundleVersion -string 2 "$app/Info.plist"
  plutil -replace CFBundleShortVersionString -string 1.0.1 "$app/Info.plist"
  plutil -insert CFBundleDocumentTypes -json '[{"CFBundleTypeName":"Studio file","CFBundleTypeRole":"Viewer","LSHandlerRank":"Alternate","LSItemContentTypes":["public.data"]}]' "$app/Info.plist"
  flags=(-target "$target" -isysroot "$(xcrun --sdk "$sdk" --show-sdk-path)")
  xcrun --sdk "$sdk" clang++ "${flags[@]}" -std=c++17 -O2 -c Offline/Engine.cpp -o "$sdk/core.o"
  xcrun --sdk "$sdk" swiftc -swift-version 5 -parse-as-library -sdk "${flags[3]}" -target "$target" -O -import-objc-header Offline/API.h Offline/*.swift "$sdk/core.o" -lc++ -lz -o "$app/Studio"
  if [[ "$sdk" == iphoneos ]]; then
    (cd iphoneos && zip -qr ../out/DylibStudioUltimate-unsigned.ipa Payload)
  else
    codesign -s - --force "$app"
    id=$(xcrun simctl list devices available -j | python3 -c 'import json,sys;print(next(d["udid"] for k,v in reversed(sorted(json.load(sys.stdin)["devices"].items())) if "iOS" in k for d in v if "iPhone" in d["name"]))')
    xcrun simctl bootstatus "$id" -b
    xcrun simctl install "$id" "$app"
    dir=$(xcrun simctl get_app_container "$id" app.dylibstudio.ultimate data)
    mkdir -p "$dir/tmp"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64-apple-ios16.0 Offline/Menu.c -o "$dir/tmp/Example.dylib"
    xcrun --sdk iphoneos clang -dynamiclib -target arm64e-apple-ios16.0 Offline/Menu.c -o "$dir/tmp/ExampleE.dylib"
    xcrun simctl launch "$id" app.dylibstudio.ultimate --self-test
    dir=$(xcrun simctl get_app_container "$id" app.dylibstudio.ultimate data)
    for i in {1..30}; do
      if [[ -f "$dir/Documents/pass" ]]; then cat "$dir/Documents/pass"; exit 0; fi
      sleep 1
    done
    exit 1
  fi
done
