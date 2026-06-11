#!/bin/sh
# Build sixdigits for macOS arm64, Linux x86_64, and Windows x86_64.
# Needs Zig 0.17 (set ZIG to its path). The macOS target also needs Apple clang on a Mac.
set -eu
cd "$(dirname "$0")"
zig="${ZIG:-zig}"
objects=build/objects
mkdir -p "$objects" build/mac build/linux build/windows

compile() {
    "$@" -std=gnu11 -Oz -ffreestanding -fno-stack-protector -fno-unwind-tables \
        -fno-asynchronous-unwind-tables -fomit-frame-pointer -fno-ident \
        -Wall -Wextra -Wno-parentheses -Wno-bitwise-op-parentheses sixdigits.c
}

if [ "$(uname -s)" = Darwin ]; then
    compile clang -arch arm64 -Wl,-dead_strip -Wl,-x -o build/mac/sixdigits
fi

compile "$zig" clang --target=x86_64-unknown-linux-gnu -fno-pic -fno-pie -c -o "$objects/linux.o"
"$zig" ld.lld -T linux.ld -s --gc-sections -z norelro -z nosectionheader -o "$objects/linux" "$objects/linux.o"
# The first program header covers the headers and all code. Drop what follows it.
head -c "$(od -A n -t u8 -j 96 -N 8 "$objects/linux" | tr -d ' ')" "$objects/linux" > build/linux/sixdigits
chmod 755 build/linux/sixdigits

compile "$zig" clang --target=x86_64-pc-windows-gnu -c -o "$objects/windows.o"
for library in kernel32 bcrypt; do
    "$zig" lib "/def:$library.def" /machine:x64 "/out:$objects/$library.lib"
done
"$zig" lld-link /entry:mainCRTStartup /subsystem:console /nodefaultlib /opt:ref /merge:.rdata=.text \
    /out:build/windows/sixdigits.exe "$objects/windows.o" "$objects/kernel32.lib" "$objects/bcrypt.lib"

# The downloads. The archives keep the execute permission.
if [ -e build/mac/sixdigits ]; then
    zip -q -X -j -FS build/sixdigits.zip build/mac/sixdigits
fi
COPYFILE_DISABLE=1 tar --no-xattrs --format=ustar --owner=0 --group=0 \
    -czf build/sixdigits.tar.gz -C build/linux sixdigits
cp build/windows/sixdigits.exe build/sixdigits.exe

wc -c build/*/sixdigits* build/sixdigits.*
