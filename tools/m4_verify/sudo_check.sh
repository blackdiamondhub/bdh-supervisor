#!/bin/sh
# Run tests/test_m4_verify_sudo.py under real sudo in a throwaway container (needs Docker).
# Users: pwuser (password required), npuser (NOPASSWD), cacheuser (password, global timestamp so a
# cached credential really is reused across the test's processes). The password is a random dummy.
set -eu
repo=$(cd "$(dirname "$0")/../.." && pwd)
exec docker run --rm -v "$repo":/src:ro python:3.12-slim sh -euc '
apt-get -qq update >/dev/null && apt-get -qq install -y sudo >/dev/null
pip -q install pytest >/dev/null 2>&1
export M4_SUDO_DUMMY="dummyPW-9$(head -c 12 /dev/urandom | od -An -tx1 | tr -d " \n")"
for u in pwuser npuser cacheuser; do useradd -m -s /bin/sh "$u"; echo "$u:$M4_SUDO_DUMMY" | chpasswd; done
{ echo "pwuser ALL=(ALL) ALL"; echo "npuser ALL=(ALL) NOPASSWD: ALL"; echo "cacheuser ALL=(ALL) ALL"
  echo "Defaults:cacheuser timestamp_type=global, timestamp_timeout=10"; } > /etc/sudoers.d/m4
chmod 440 /etc/sudoers.d/m4
cp -r /src /w && cd /w
python -m pytest -q -p no:cacheprovider tests/test_m4_verify_sudo.py -rs
'
