#!/bin/sh
# Rebuild the shield objects that Homefield embeds. Needs clang and
# llvm-strip with the BPF target.
set -eu
cd "$(dirname "$0")"
CLANG="${CLANG:-clang}"
LLVM_STRIP="${LLVM_STRIP:-llvm-strip}"
for source in *.bpf.c; do
  object="${source%.bpf.c}.bpf.o"
  "$CLANG" -target bpfel -mcpu=v2 -O2 -g -Wall -Werror -fdebug-compilation-dir=. \
    -c "$source" -o "$object"
  "$LLVM_STRIP" -g "$object"
done
