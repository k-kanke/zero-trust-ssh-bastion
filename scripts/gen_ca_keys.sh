#!/usr/bin/env bash
set -euo pipefail
mkdir -p secrets
if [ -f secrets/ca_user ]; then
  echo "secrets/ca_user already exists"; exit 0
fi
ssh-keygen -t ed25519 -f secrets/ca_user -N ""
echo "CA keys generated at secrets/ca_user(.pub)"
