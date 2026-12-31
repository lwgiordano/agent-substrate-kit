#!/bin/bash
# Update the kit and every project on this computer that has it installed.
#   bash kit-update.sh --setup   once: adds the command kit-update to your terminal
#   kit-update                   from then on
# This file finds a Python new enough for the kit; scripts/kit_update.py does the work.
# It stays valid for the bash 3.2 that comes with a Mac.
set -u
[ -t 0 ] && export KIT_UPDATE_TERMINAL=1     # read on Windows, where Python cannot tell
kit="$(cd "$(dirname "$0")" && pwd -P)" || exit 1
for c in python3 python $(printf 'python3.%s ' 14 13 12 11) \
         /Library/Frameworks/Python.framework/Versions/Current/bin/python3 \
         /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  p="$(command -v "$c" 2>/dev/null)" || continue
  "$p" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)' 2>/dev/null || continue
  exec "$p" -I "$kit/scripts/kit_update.py" "$@"
done
echo "Python 3.11 or newer is needed. On a Mac with Homebrew:  brew install python@3.13" >&2
echo "Or download it from python.org. Then run this again." >&2
exit 1
