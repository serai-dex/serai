use crate::Os;

const MIMALLOC_VERSION: &str = "b6d7aea7fb5715860553ed358d8beccab6de7902"; // 3.7.3
const HARDENING_FLAGS: &str = "-DMI_SECURE=FULL -DMI_GUARDED=ON -DMI_XMALLOC=ON";
#[rustfmt::skip]
const CONFIG_FLAGS: &str =
  "-DCMAKE_BUILD_TYPE=Release -DMI_OPT_ARCH=ON -DMI_OVERRIDE=ON -DMI_ENV_PREFIX=SERAI -DMI_STATS=OFF -DMI_PROFILE=OFF";
const COMPILATION_FLAGS: &str =
  "-DMI_BUILD_SHARED=ON -DMI_BUILD_STATIC=OFF -DMI_BUILD_OBJECT=OFF -DMI_BUILD_TESTS=OFF";

pub fn mimalloc(os: Os, release: bool) -> String {
  let build_script = |env, additional_flags| {
    let flags = format!("{HARDENING_FLAGS} {CONFIG_FLAGS} {COMPILATION_FLAGS} {additional_flags}");
    format!(
      r#"
RUN <<-'EOF'
  set -e

  git clone https://github.com/microsoft/mimalloc
  cd mimalloc
  git checkout {MIMALLOC_VERSION}

  # For some reason, `mimalloc` contains binary blobs in the repository, so we remove those now
  rm -rf .git ./bin

  mkdir -p out
  cd out

  export CFLAGS="$CFLAGS -O2 -fPIC -fstack-protector-strong -fstack-clash-protection"

  {env} cmake {flags} ..
  make

  cd ..

  # Copy the built library to the original directory
  cd ..
  cp mimalloc/out/libmimalloc-*.so ./libmimalloc.so
  # Clean up the source directory
  rm -rf ./mimalloc
EOF
  "#
    )
    // https://github.com/moby/buildkit/issues/4282
    .replace('\r', "")
  };

  let alpine_build = build_script("CC=$(uname -m)-alpine-linux-musl-gcc", "-DMI_LIBC_MUSL=ON");
  let debian_build = build_script("", if !release { "-DMI_TRACK=ASAN" } else { "" });

  let alpine_mimalloc = format!(
    r#"
FROM alpine:latest AS mimalloc-alpine

RUN apk update && apk upgrade && apk --no-cache add musl-dev gcc make cmake git

{alpine_build}
"#
  );

  let debian_mimalloc = format!(
    r#"
FROM debian:stable-slim AS mimalloc-debian

RUN apt update && apt upgrade -y && apt install -y gcc make cmake git

{debian_build}
"#
  );

  match os {
    Os::Alpine => alpine_mimalloc,
    Os::Debian => debian_mimalloc,
  }
}
