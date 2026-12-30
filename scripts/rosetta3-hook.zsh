# Drop-in zsh integration to automatically run .elf (and ELF) binaries via rosetta3.
# Sourced from ~/.zshrc

: "${ROSETTA3_BIN:=$HOME/.local/bin/rosetta3}"

case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) export PATH="$HOME/.local/bin:$PATH" ;;
esac

_rosetta3_is_elf() {
  local target="$1"
  [[ -f "$target" ]] || return 1
  local magic
  magic=$(LC_ALL=C head -c 4 "$target" 2>/dev/null)
  [[ "$magic" == $'\x7fELF' ]]
}

# Suffix alias: typing `file.elf` or `./file.elf` runs it via rosetta3
alias -s elf="$ROSETTA3_BIN"

# Fallback handler for `.elf` or ELF binaries invoked with arguments
command_not_found_handler() {
  local cmd="$1"
  shift
  if [[ "$cmd" == *.elf && -f "$cmd" ]] || _rosetta3_is_elf "$cmd"; then
    "$ROSETTA3_BIN" "$cmd" "$@"
    return $?
  fi
  print -u2 "zsh: command not found: $cmd"
  return 127
}

# Explicit helpers
r3run() {
  local cmd="$1"
  shift
  if [[ "$cmd" == *.elf && -f "$cmd" ]] || _rosetta3_is_elf "$cmd"; then
    "$ROSETTA3_BIN" "$cmd" "$@"
  else
    "$cmd" "$@"
  fi
}

r3exec() {
  ROSETTA3_BIN="$ROSETTA3_BIN" \
  DYLD_INSERT_LIBRARIES="${ROSETTA3_HOOK_DYLIB:-$HOME/.local/lib/librosetta3_hook.dylib}" \
  "$@"
}
