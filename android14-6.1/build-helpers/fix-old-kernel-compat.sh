#!/bin/bash
# Runs BEFORE patch application — only fix vanilla kernel issues here
# Post-patch fixes (show_pad, etc.) are in each build workflow
set -euo pipefail

KERNEL_COMMON="$1"
SUBLEVEL="$2"

cd "$KERNEL_COMMON" || exit 1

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
