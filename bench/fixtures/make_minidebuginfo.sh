#!/bin/sh
# make_minidebuginfo.sh SRC OUT [bad]: a shared library whose .symtab is
# stripped and whose local function symbols live in an xz-compressed
# .gnu_debugdata section (MiniDebugInfo, the GDB recipe, as Android ships its
# system libraries). With "bad", .gnu_debugdata holds garbage instead.
set -e
src=$1 out=$2 bad=${3:-}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
gcc -shared -fPIC -O1 -o "$out" "$src"
nm -D "$out" --format=posix --defined-only | awk '{print $1}' | sort > "$tmp/dynsyms"
nm "$out" --format=posix --defined-only | awk '$2 == "T" || $2 == "t" {print $1}' | sort > "$tmp/funcsyms"
comm -13 "$tmp/dynsyms" "$tmp/funcsyms" > "$tmp/keep"
objcopy --only-keep-debug "$out" "$tmp/debug"
objcopy -S --remove-section .gdb_index --remove-section .comment \
	--keep-symbols="$tmp/keep" "$tmp/debug" "$tmp/mini"
strip --strip-all -R .comment "$out"
if [ "$bad" = bad ]; then
	printf '\375\067zXZ\000\000garbage-not-an-xz-stream' > "$tmp/mini.xz"
else
	xz -c "$tmp/mini" > "$tmp/mini.xz"
fi
objcopy --add-section .gnu_debugdata="$tmp/mini.xz" "$out"
