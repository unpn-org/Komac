#!/usr/bin/env bash
set -euo pipefail

install_packages() {
  sudo apt-get update
  sudo apt-get install --yes --no-install-recommends "$@"
}

rust_target="${1:?Rust target is required}"
case "${rust_target}" in
  x86_64-unknown-linux-gnu|x86_64-unknown-linux-musl) package_arch=amd64 ;;
  aarch64-unknown-linux-gnu|aarch64-unknown-linux-musl) package_arch=arm64 ;;
  *) echo "Unsupported Linux target: ${rust_target}" >&2; exit 1 ;;
esac

target_key="${rust_target//-/_}"
target_arch="${rust_target%%-*}"
host_arch="$(dpkg --print-architecture)"
build_env=()
x86_cpu_flags=-march=x86-64-v3
x86_cflags="${x86_cpu_flags}"

if [[ "${host_arch}" != "${package_arch}" ]]; then
  if [[ "${host_arch}/${package_arch}" != arm64/amd64 ]]; then
    echo "Unsupported cross compilation: ${host_arch} to ${package_arch}" >&2
    exit 1
  fi

  # shellcheck source=/dev/null
  source /etc/os-release
  sudo dpkg --add-architecture amd64
  sudo sed -i -e '/^Architectures:/d' -e '/^Types:/a Architectures: arm64' /etc/apt/sources.list.d/ubuntu.sources
  printf 'deb [arch=amd64] https://%s.ubuntu.com/ubuntu %s main universe\n' \
    archive "${VERSION_CODENAME}" archive "${VERSION_CODENAME}-updates" security "${VERSION_CODENAME}-security" |
    sudo tee /etc/apt/sources.list.d/komac-amd64.list > /dev/null
fi

if [[ "${rust_target}" == *-musl ]]; then
  install_packages "musl-dev:${package_arch}"

  musl_compiler="${target_arch}-linux-musl-gcc"
  build_env+=(
    "CARGO_TARGET_${target_key^^}_LINKER=${musl_compiler}"
    "CC_${target_key}=${musl_compiler}"
    "AR_${target_key}=${target_arch}-linux-gnu-ar"
    "RANLIB_${target_key}=${target_arch}-linux-gnu-ranlib"
  )
elif [[ "${host_arch}" != "${package_arch}" ]]; then
  install_packages gcc-x86-64-linux-gnu libc6-dev-amd64-cross libssl-dev:amd64

  # OpenSSL splits its headers between the common and x86-64 include directories.
  x86_cflags="${CFLAGS_x86_64_unknown_linux_gnu:-${TARGET_CFLAGS:-${CFLAGS:-${x86_cpu_flags}}}}"
  x86_cflags+=" -isystem /usr/include/x86_64-linux-gnu"
  build_env+=(
    "CARGO_TARGET_${target_key^^}_LINKER=x86_64-linux-gnu-gcc"
    "CC_${target_key}=x86_64-linux-gnu-gcc"
    "AR_${target_key}=x86_64-linux-gnu-ar"
    "RANLIB_${target_key}=x86_64-linux-gnu-ranlib"
    "${target_key^^}_OPENSSL_INCLUDE_DIR=/usr/include"
    "${target_key^^}_OPENSSL_LIB_DIR=/usr/lib/x86_64-linux-gnu"
  )
fi

if [[ "${target_arch}" == x86_64 ]]; then
  build_env+=("CFLAGS_${target_key}=${x86_cflags}" "CXXFLAGS_${target_key}=${x86_cpu_flags}")
fi

if [[ "${2:-}" == node ]]; then
  build_rustflags="-Z unstable-options -C linker-features=+lld -C link-self-contained=+linker"
  if [[ "${rust_target}" == *-musl ]]; then
    # Ubuntu's OpenSSL packages use glibc. Stage the musl libraries and headers from Alpine.
    alpine_repo="https://dl-cdn.alpinelinux.org/alpine/latest-stable/main/${target_arch}"
    openssl_dir="${RUNNER_TEMP}/openssl-musl"
    mkdir -p "${openssl_dir}"
    openssl_version="$(curl -fsSL --retry 3 "${alpine_repo}/APKINDEX.tar.gz" | tar -xzO APKINDEX |
      awk '/^P:/ { package = $0 } package == "P:openssl-dev" && /^V:/ { print substr($0, 3) }')"
    : "${openssl_version:?openssl-dev missing from the Alpine package index}"
    for package in openssl-dev libssl3 libcrypto3; do
      curl -fsSL --retry 3 "${alpine_repo}/${package}-${openssl_version}.apk" |
        tar -xz --ignore-zeros --warning=no-unknown-keyword -C "${openssl_dir}"
    done
    build_env+=("${target_key^^}_OPENSSL_DIR=${openssl_dir}/usr")

    # Rust's dynamic musl std requests gcc_s. Link its bundled static unwinder.
    target_libdir="$(rustc --print target-libdir --target "${rust_target}")"
    cp "${target_libdir}/self-contained/libunwind.a" "${RUNNER_TEMP}/libgcc_s.a"
    build_rustflags+=" -L native=${RUNNER_TEMP}"
  fi
  build_env+=("${target_key^^}_OPENSSL_STATIC=0" "CARGO_BUILD_RUSTFLAGS=${build_rustflags}")
fi

if ((${#build_env[@]})); then
  printf '%s\n' "${build_env[@]}" >> "$GITHUB_ENV"
fi
