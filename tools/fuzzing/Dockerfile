# Debian 13 com clang e libFuzzer, para o fuzzing do verificador em C (tools/fuzzing.py).
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang libclang-rt-19-dev libc6-dev libssl-dev make pkg-config \
 && rm -rf /var/lib/apt/lists/*
