#!/bin/bash
# Pre-adapt old android13-5.15 kernel source for patch compatibility
# Called BEFORE applying 50_ patch
#
# Fix 1: glibc 2.38 (sublevel <123) — C99 for-loop syntax

set -euo pipefail

KERNEL_COMMON="$1"
SUBLEVEL="$2"

cd "$KERNEL_COMMON" || exit 1

if [[ "$SUBLEVEL" -lt 123 ]]; then
  echo "Applying glibc 2.38 compatibility fix for sublevel $SUBLEVEL (<123)"

  BTFIDS_MK="tools/bpf/resolve_btfids/Makefile"
  if [[ -f "$BTFIDS_MK" ]]; then
    sed -i 's/\$(Q)\$(MAKE) -C \$(SUBCMD_SRC) OUTPUT=\$(abspath \$(dir \$@))\/ \$(abspath \$@)/$(Q)$(MAKE) -C $(SUBCMD_SRC) EXTRA_CFLAGS="$(CFLAGS)" OUTPUT=$(abspath $(dir $@))\/ $(abspath $@)/' "$BTFIDS_MK" 2>/dev/null || true
  fi

  PARSE_OPTS="tools/lib/subcmd/parse-options.c"
  if [[ -f "$PARSE_OPTS" ]]; then
    sed -i '/char \*buf = NULL;/a\\tint i;' "$PARSE_OPTS" 2>/dev/null || true
    sed -i 's/for (int i = 0; subcommands\[i\]; i++) {/for (i = 0; subcommands[i]; i++) {/' "$PARSE_OPTS" 2>/dev/null || true
    sed -i '/if (subcommands) {/a\\t\tint i;' "$PARSE_OPTS" 2>/dev/null || true
    sed -i 's/for (int i = 0; subcommands\[i\]; i++)/for (i = 0; subcommands[i]; i++)/' "$PARSE_OPTS" 2>/dev/null || true
  fi

  echo "glibc 2.38 compatibility fix complete"
fi

# Newer 5.15/6.1 GKI added this include. The SUSFS namespace hunk expects it,
# and older sublevels in this tree do not have it yet.
NS="fs/namespace.c"
if [ -f "$NS" ] && grep -q '#include "pnode.h"' "$NS" && ! grep -q '#include <trace/hooks/blk.h>' "$NS"; then
  echo "Adding namespace blk trace include for SUSFS patch context"
  python3 - "$NS" <<'PY'
import pathlib, sys
path = pathlib.Path(sys.argv[1])
text = path.read_text()
needle = '#include "pnode.h"\n#include "internal.h"\n'
insert = '#include "pnode.h"\n#include "internal.h"\n#include <trace/hooks/blk.h>\n'
if needle in text:
    path.write_text(text.replace(needle, insert, 1))
PY
fi
