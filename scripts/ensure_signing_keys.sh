#!/usr/bin/env bash

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  printf 'Source this helper from ./revivor; it exports key paths to the caller.\n' >&2
  exit 2
fi

if ! command -v openssl >/dev/null 2>&1; then
  printf 'OpenSSL is required to initialize the local Ed25519 report-signing key.\n' >&2
  return 1
fi

SIGNING_KEY_DIR="${REVIVOR_SIGNING_KEY_DIR:-$ROOT_DIR/certs}"
mkdir -p -- "$SIGNING_KEY_DIR"
chmod 700 -- "$SIGNING_KEY_DIR"
REVIVOR_SIGNING_PRIVATE_KEY="${REVIVOR_SIGNING_PRIVATE_KEY:-$SIGNING_KEY_DIR/revivor_signing_private.pem}"
REVIVOR_SIGNING_PUBLIC_KEY="${REVIVOR_SIGNING_PUBLIC_KEY:-$SIGNING_KEY_DIR/revivor_signing_public.pem}"
mkdir -p -- "$(dirname -- "$REVIVOR_SIGNING_PRIVATE_KEY")" \
  "$(dirname -- "$REVIVOR_SIGNING_PUBLIC_KEY")"

if [[ ! -e "$REVIVOR_SIGNING_PRIVATE_KEY" ]]; then
  if [[ -e "$REVIVOR_SIGNING_PUBLIC_KEY" ]]; then
    printf 'Public signing key exists but private key is missing; refusing to replace the signing identity.\n' >&2
    return 1
  fi
  private_key_tmp="$(mktemp "${REVIVOR_SIGNING_PRIVATE_KEY}.tmp.XXXXXX")"
  if ! (umask 077; openssl genpkey -algorithm Ed25519 -out "$private_key_tmp"); then
    rm -f -- "$private_key_tmp"
    printf 'Could not create the local Ed25519 private signing key.\n' >&2
    return 1
  fi
  chmod 600 -- "$private_key_tmp"
  mv -- "$private_key_tmp" "$REVIVOR_SIGNING_PRIVATE_KEY"
fi
if ! openssl pkey -in "$REVIVOR_SIGNING_PRIVATE_KEY" -noout >/dev/null 2>&1; then
  printf 'Configured Ed25519 private signing key is invalid: %s\n' "$REVIVOR_SIGNING_PRIVATE_KEY" >&2
  return 1
fi
chmod 600 -- "$REVIVOR_SIGNING_PRIVATE_KEY"

public_key_tmp="$(mktemp "${REVIVOR_SIGNING_PUBLIC_KEY}.tmp.XXXXXX")"
if ! openssl pkey \
  -in "$REVIVOR_SIGNING_PRIVATE_KEY" \
  -pubout \
  -out "$public_key_tmp"; then
  rm -f -- "$public_key_tmp"
  printf 'Could not derive the Ed25519 public key from the configured private key.\n' >&2
  return 1
fi
if [[ -e "$REVIVOR_SIGNING_PUBLIC_KEY" ]]; then
  if ! cmp -s -- "$public_key_tmp" "$REVIVOR_SIGNING_PUBLIC_KEY"; then
    rm -f -- "$public_key_tmp"
    printf 'Configured Ed25519 public and private signing keys do not match.\n' >&2
    return 1
  fi
  rm -f -- "$public_key_tmp"
else
  chmod 644 -- "$public_key_tmp"
  mv -- "$public_key_tmp" "$REVIVOR_SIGNING_PUBLIC_KEY"
fi

LEAF_TOKEN_PATH="$SIGNING_KEY_DIR/revivor_leaf_token"
if [[ -z "${REVIVOR_LEAF_TOKEN:-}" ]]; then
  if [[ ! -s "$LEAF_TOKEN_PATH" ]]; then
    leaf_token_tmp="$(mktemp "${LEAF_TOKEN_PATH}.tmp.XXXXXX")"
    if ! (umask 077; openssl rand -hex 32 >"$leaf_token_tmp"); then
      rm -f -- "$leaf_token_tmp"
      printf 'Could not create the local leaf-ingestion token.\n' >&2
      return 1
    fi
    chmod 600 -- "$leaf_token_tmp"
    mv -- "$leaf_token_tmp" "$LEAF_TOKEN_PATH"
  fi
  REVIVOR_LEAF_TOKEN="$(<"$LEAF_TOKEN_PATH")"
fi
if [[ -z "$REVIVOR_LEAF_TOKEN" ]]; then
  printf 'The Revivor leaf-ingestion token is empty.\n' >&2
  return 1
fi

export REVIVOR_SIGNING_PRIVATE_KEY REVIVOR_SIGNING_PUBLIC_KEY
export REVIVOR_LEAF_TOKEN
printf 'Local Ed25519 report-signing key is ready; private key remains on this host.\n'
