#!/bin/sh
# Build sixdigits for macOS arm64, Linux x86_64, and Windows x86_64.
# Each system gets two programs: sixdigits, and sixdigits with the screen (sixdigits-tui).
# Needs zip and Zig 0.17 (set ZIG to its path). The macOS target also needs Apple clang on a Mac.
set -eu
cd "$(dirname "$0")"
zig="${ZIG:-zig}"
objects=build/objects
mkdir -p "$objects"

for library in kernel32 bcrypt; do
    "$zig" lib "/def:$library.def" /machine:x64 "/out:$objects/$library.lib"
done

compile() {
    "$@" -std=gnu11 -Oz -ffreestanding -fno-stack-protector -fno-unwind-tables \
        -fno-asynchronous-unwind-tables -fomit-frame-pointer -fno-ident \
        -Wall -Wextra -Wno-parentheses -Wno-bitwise-op-parentheses sixdigits.c
}

# build_program NAME [COMPILER FLAG...]
build_program() {
    name=$1
    shift
    out=build/$name
    mkdir -p "$out/mac" "$out/linux" "$out/windows"

    if [ "$(uname -s)" = Darwin ]; then
        compile clang "$@" -arch arm64 -Wl,-dead_strip -Wl,-x -o "$out/mac/sixdigits"
        zip -q -X -j -FS "build/$name.zip" "$out/mac/sixdigits"
    fi

    compile "$zig" clang "$@" --target=x86_64-unknown-linux-gnu -fno-pic -fno-pie -c -o "$objects/linux.o"
    "$zig" ld.lld -T linux.ld -s --gc-sections -z norelro -z nosectionheader -o "$objects/linux" "$objects/linux.o"
    # The first program header covers the headers and all code. Drop what follows it.
    head -c "$(od -A n -t u8 -j 96 -N 8 "$objects/linux" | tr -d ' ')" "$objects/linux" > "$out/linux/sixdigits"
    chmod 755 "$out/linux/sixdigits"
    COPYFILE_DISABLE=1 tar --no-xattrs --format=ustar --owner=0 --group=0 \
        -czf "build/$name.tar.gz" -C "$out/linux" sixdigits

    compile "$zig" clang "$@" --target=x86_64-pc-windows-gnu -c -o "$objects/windows.o"
    "$zig" lld-link /entry:mainCRTStartup /subsystem:console /nodefaultlib /opt:ref /merge:.rdata=.text \
        "/out:$out/windows/sixdigits.exe" "$objects/windows.o" "$objects/kernel32.lib" "$objects/bcrypt.lib"
}

build_program sixdigits
cp build/sixdigits/windows/sixdigits.exe build/sixdigits.exe

# The archive keeps the name sixdigits.exe. A bare download would be sixdigits-tui.exe.
build_program sixdigits-tui -DSCREEN
zip -q -X -j -FS build/sixdigits-tui-windows.zip build/sixdigits-tui/windows/sixdigits.exe

wc -c build/sixdigits*/*/sixdigits* build/sixdigits*.*
