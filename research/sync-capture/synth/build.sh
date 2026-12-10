#!/usr/bin/env bash
# Builds the synthetic-peer harness (harness.c) against the vendored Golden Gate and Mbed TLS
# sources in Packages/FerryKit/Sources/GoldenGateCore, using the same source set and defines as
# Packages/FerryKit/Package.swift. Output: research/sync-capture/synth/.build/harness (gitignored).
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
ggc="$here/../../../Packages/FerryKit/Sources/GoldenGateCore"
ggc="$(cd "$ggc" && pwd)"
out="$here/.build"
mkdir -p "$out/obj"

flags=(
  -std=gnu11 -O1 -w -fno-objc-arc -mmacosx-version-min=14.0
  -I"$ggc/vendor/golden-gate" -I"$ggc/vendor/golden-gate/xp/mbedtls/configs"
  -I"$ggc/vendor/mbedtls/include" -I"$ggc/vendor/mbedtls/library" -I"$ggc/config" -I"$ggc/include"
  '-DMBEDTLS_CONFIG_FILE="gg_dtls_default_config_v3.h"'
  '-DMBEDTLS_USER_CONFIG_FILE="ferry_mbedtls_user_config.h"'
  -D_THREAD_SAFE -DGG_CONFIG_ENABLE_THREAD_GUARDS -DGG_CONFIG_THREAD_GUARDS_ASSERT
  -DGG_CONFIG_DEFAULT_SOCKETS_MODULE=Nip -DGG_CONFIG_MODULE_INIT_COMMON -DGG_CONFIG_MODULE_INIT_NIP
)

# Every vendored source plus ferry_secure_random.c (the same set SwiftPM compiles), minus
# ferry_link.c, which the harness does not use.
list="$out/sources.txt"
find "$ggc" \( -name '*.c' -o -name '*.m' \) ! -name ferry_link.c | sort > "$list"

compile() {
  src="$1"; shift
  obj="$out/obj/$(printf '%s' "$src" | shasum | cut -c1-16)-$(basename "$src").o"
  if [[ ! -f "$obj" || "$src" -nt "$obj" || "$here/build.sh" -nt "$obj" ]]; then
    clang "$@" -c "$src" -o "$obj"
  fi
  echo "$obj"
}
export -f compile
export here out
objs="$(xargs -P 8 -I{} bash -c 'compile "$@"' _ {} "${flags[@]}" < "$list")"

# shellcheck disable=SC2086
clang "${flags[@]}" "$here/harness.c" $objs -framework Security -framework Foundation -o "$out/harness"
echo "built $out/harness"
