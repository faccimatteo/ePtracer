#!/bin/sh
# Build and run the standalone unit tests of the splice userspace modules.
# Usage: bench/run_unit.sh
set -e
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
out="$(mktemp -d "${TMPDIR:-/tmp}/eptracer_unit.XXXXXX")"
trap 'rm -rf "$out"' EXIT

cc="gcc -O2 -Wall -Wextra -I$root/src/include"
t="$root/src/tracers"

$cc "$here/test_tls_keys.c" "$t/tls_keys.c" "$t/tls_record.c" \
	-lcrypto -lpthread -o "$out/test_tls_keys"
echo "== tls_keys =="
"$out/test_tls_keys"

$cc "$here/test_tls_anchor.c" "$t/tls_anchor.c" -lelf -o "$out/test_tls_anchor"
echo "== tls_anchor =="
"$out/test_tls_anchor"

$cc "$here/test_http1_frame.c" "$t/http1_frame.c" -o "$out/test_http1_frame"
echo "== http1_frame =="
"$out/test_http1_frame"

$cc "$here/test_json_out.c" "$t/json_out.c" -lpthread -o "$out/test_json_out"
echo "== json_out =="
"$out/test_json_out"

$cc -Wno-unused-function "$here/test_stack_triggers.c" -o "$out/test_stack_triggers"
echo "== stack_triggers =="
"$out/test_stack_triggers"

# against the blazesym library the tracer links (make builds it): the check
# to run after moving the submodule
blz="$root/blazesym/target/release/libblazesym_c.a"
if [ -f "$blz" ]; then
	$cc "$here/test_symbolize.c" "$t/symbolize.c" "$blz" -lpthread -ldl -lm -lrt \
		-o "$out/test_symbolize"
	# libraries with MiniDebugInfo, good and corrupt (needs binutils and xz)
	if command -v xz >/dev/null && command -v objcopy >/dev/null; then
		"$here/fixtures/make_minidebuginfo.sh" "$here/fixtures/mdi.c" "$out/libmdi.so"
		"$here/fixtures/make_minidebuginfo.sh" "$here/fixtures/mdi.c" "$out/libbad.so" bad
		export MDI_LIB="$out/libmdi.so" BAD_LIB="$out/libbad.so"
	fi
	echo "== symbolize =="
	"$out/test_symbolize"
else
	echo "== symbolize: skipped, build blazesym first (make) =="
fi
