#!/bin/bash

# Halt on any error, fail on undefined variables, and catch pipeline failures
set -euo pipefail

# This suite owns its fixture HOME even when invoked through sudo, and its
# config under that HOME even where the caller's environment points
# XDG_CONFIG_HOME elsewhere (CI runners do).
unset SUDO_UID XDG_CONFIG_HOME
# Nor does it wait for a keyboard: a question it does not answer itself, such
# as a backup asking about an application open on this machine (D84), reads
# end of input.
exec </dev/null

GREEN='\033[0;32m'
RED='\033[0;31m'
BLUE='\033[0;34m'
NC='\033[0m'

PORTABLE_VFAT_MOUNT=""
PORTABLE_VFAT_LOOP=""
CASEFOLD_MOUNT=""
CASEFOLD_LOOP=""
BTRFS_MOUNT=""
BTRFS_LOOP=""
BTRFS_WRITER=""
FULL_MOUNT=""
FULL_LOOP=""

# Every backup whose scope exports a package list forks the distribution's real
# listing command, and a single `dnf repoquery` costs more than the entire rest
# of this suite. Only Phase 5 is about that command's own output; every other
# phase just needs *a* package list to exist. So the suite runs with stubs ahead
# of the real tools on PATH, and Phase 5 restores REAL_PATH to exercise the
# genuine one exactly once.
# backup and restore require root (docs/DECISIONS.md D62). The suite drives a
# build that skips only that check, so it runs as an ordinary user; Phase 9
# checks the real binary's refusal.
MIGR="${MIGR:-./migr-unprivileged}"

STUB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/stubs" && pwd)"
export REAL_PATH="$PATH"
export PATH="$STUB_DIR:$PATH"

# --- 1. SETUP & TEARDOWN ---
setup() {
    TEST_DIR=$(mktemp -d) # opens a subshell, runs `mktemp -d`, and assigns output to TEST_DIR
    # export makes the variable available to subprocesses
    # since child processes won't have access to parent shell's variables by default
    export TEST_DIR
    export HOME="$TEST_DIR/home"
    export BACKUP_DIR="$TEST_DIR/backup_drive"

    mkdir -p "$HOME/Documents"
    mkdir -p "$HOME/Desktop"
    mkdir -p "$HOME/Downloads"
    mkdir -p "$HOME/Pictures"
    mkdir -p "$HOME/Videos"
    mkdir -p "$HOME/Music"
    mkdir -p "$HOME/Projects"
    mkdir -p "$HOME/.ssh"
    mkdir -p "$HOME/.gnupg"
    mkdir -p "$HOME/.mozilla/firefox/profile"
    mkdir -p "$HOME/.config/google-chrome/Default"
    mkdir -p "$HOME/.local/share"
    mkdir -p "$HOME/.local/state"
    mkdir -p "$HOME/.local/bin"
    mkdir -p "$HOME/.local/lib/some-marker-app"
    mkdir -p "$BACKUP_DIR"

    echo "test doc"  > "$HOME/Documents/note.txt"
    echo "desktop"   > "$HOME/Desktop/keep.txt"
    echo "video"     > "$HOME/Videos/clip.txt"
    echo "music"     > "$HOME/Music/song.txt"
    mkfifo "$HOME/Documents/events.fifo"
    echo "secret"    > "$HOME/.ssh/config"
    echo "gituser"   > "$HOME/.gitconfig"
    echo "alias ll='ls -la'" > "$HOME/.bashrc"
    echo "export BASH_PROFILE_MARKER=1" > "$HOME/.bash_profile"
    echo "export PATH"       > "$HOME/.profile"
    echo "export ZSH_MARKER=1" > "$HOME/.zshrc"
    echo "set -g mouse on" > "$HOME/.tmux.conf"
    echo "config marker" > "$HOME/.config/some-marker-file"
    echo "data marker" > "$HOME/.local/share/some-marker-file"
    echo "state marker" > "$HOME/.local/state/some-marker-file"
    echo '#!/bin/sh' > "$HOME/.local/bin/some-marker-tool"
    chmod 755 "$HOME/.local/bin/some-marker-tool"
    echo "app marker" > "$HOME/.local/lib/some-marker-app/some-marker-file"
    ln -s "$HOME/Documents/note.txt" "$HOME/Documents/shortcut"
    # 0600 file + an absolute symlink to it: backing up the symlink must not
    # chmod the target. Regression fixture for the symlink source-mutation bug.
    chmod 600 "$HOME/.ssh/config"
    ln -s "$HOME/.ssh/config" "$HOME/Documents/cfg-link"
    echo "places"    > "$HOME/.mozilla/firefox/profile/places.sqlite"
    echo "prefs"     > "$HOME/.config/google-chrome/Default/Preferences"
}

teardown() {
    if [ -n "$PORTABLE_VFAT_MOUNT" ]; then
        umount -l "$PORTABLE_VFAT_MOUNT" 2>/dev/null || true
    fi
    if [ -n "$PORTABLE_VFAT_LOOP" ]; then
        losetup -d "$PORTABLE_VFAT_LOOP" 2>/dev/null || true
    fi
    if [ -n "$CASEFOLD_MOUNT" ]; then
        umount -l "$CASEFOLD_MOUNT" 2>/dev/null || true
    fi
    if [ -n "$CASEFOLD_LOOP" ]; then
        losetup -d "$CASEFOLD_LOOP" 2>/dev/null || true
    fi
    if [ -n "$BTRFS_WRITER" ]; then
        kill "$BTRFS_WRITER" 2>/dev/null || true
        wait "$BTRFS_WRITER" 2>/dev/null || true
    fi
    if [ -n "$BTRFS_MOUNT" ]; then
        umount -l "$BTRFS_MOUNT" 2>/dev/null || true
    fi
    if [ -n "$BTRFS_LOOP" ]; then
        losetup -d "$BTRFS_LOOP" 2>/dev/null || true
    fi
    if [ -n "$FULL_MOUNT" ]; then
        umount -l "$FULL_MOUNT" 2>/dev/null || true
    fi
    if [ -n "$FULL_LOOP" ]; then
        losetup -d "$FULL_LOOP" 2>/dev/null || true
    fi
    rm -rf "$TEST_DIR"
}

# Execute teardown on exit no matter what
trap teardown EXIT


# --- 2. HELPER FUNCTIONS ---
assert_contains() {
    local output="$1"
    local expected="$2"

    if [[ "$output" == *"$expected"* ]]; then
        echo -e "  ${GREEN}✓${NC} '$expected' found."
    else
        echo -e "  ${RED}✗${NC} Expected '$expected' not found!"
        echo "  Output:"
        echo "$output"
        exit 1
    fi
}

# The part of a report above its "Not included" list: what the scope covers.
included_part() {
    printf '%s' "${1%%Not included*}"
}

assert_not_contains() {
    local output="$1"
    local unexpected="$2"

    if [[ "$output" == *"$unexpected"* ]]; then
        echo -e "  ${RED}✗${NC} Unexpected '$unexpected' found!"
        echo "  Output:"
        echo "$output"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} '$unexpected' not found."
    fi
}

assert_file_exists() {
    if [ -e "$1" ]; then
        echo -e "  ${GREEN}✓${NC} '$1' exists."
    else
        echo -e "  ${RED}✗${NC} Expected file/dir not found: '$1'"
        exit 1
    fi
}

# `if` suppresses set -e, letting us safely test commands expected to fail
assert_exits_nonzero() {
    if "$@" 2>/dev/null; then # "$@" is used to pass spaces and multiple arguments correctly
        echo -e "  ${RED}✗${NC} Expected non-zero exit from: $*"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Correctly exited non-zero: $*"
    fi
}

# Stronger form: the command must exit 2, migr's failure status (D68), AND
# print an expected message. This distinguishes a clean, intentional refusal
# from a crash that also happens to exit non-zero (e.g. a segfault on a NULL
# path), which a bare exit-code check would wave through.
assert_fails_with() {
    local expected="$1"; shift
    local out rc
    set +e
    out=$("$@" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -eq 2 ] && [[ "$out" == *"$expected"* ]]; then
        # Deliberately omit "$*" here: these commands carry a multi-KB HOME that
        # would flood the log. The expected message identifies the case.
        echo -e "  ${GREEN}✓${NC} Refused with '$expected'"
    else
        echo -e "  ${RED}✗${NC} Expected exit 2 and '$expected' from: $*"
        echo "  exit=$rc  output: $out"
        exit 1
    fi
}

# The success-path counterpart to assert_fails_with(): the command must exit
# zero AND print the expected text -- used for -h/--help, which must win over
# every other flag/action combination rather than being caught by a
# cross-cutting scope check meant for ordinary arguments.
assert_succeeds_with() {
    local expected="$1"; shift
    local out rc
    set +e
    out=$("$@" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -eq 0 ] && [[ "$out" == *"$expected"* ]]; then
        echo -e "  ${GREEN}✓${NC} Succeeded with '$expected': $*"
    else
        echo -e "  ${RED}✗${NC} Expected zero exit and '$expected' from: $*"
        echo "  exit=$rc  output: $out"
        exit 1
    fi
}

# Finished and in-progress containers (docs/DECISIONS.md D71) are matched
# separately. A glob that accepts either would let a test treat a leftover
# ".partial" — the one thing a successful backup must never leave behind — as
# its result.
containers_matching() {
    local dir="$1" want="$2" entry leaf
    shopt -s nullglob
    for entry in "$dir"/migr-*; do
        [ -d "$entry" ] || continue
        leaf=$(basename "$entry")
        if [ "$want" = partial ]; then
            [[ "$leaf" == *.partial ]] || continue
            leaf="${leaf%.partial}"
        else
            [[ "$leaf" == *.partial ]] && continue
        fi
        [[ "$leaf" =~ ^migr-[[:alnum:]._-]+$ ]] && printf '%s\n' "$entry"
    done
    shopt -u nullglob
}

# Returns the single finalized container under $1, failing the suite if there
# is not exactly one — "exactly one" is itself part of what the tests assert.
sole_final_container() {
    local dir="$1" found count
    found=$(containers_matching "$dir" final)
    count=$(printf '%s' "$found" | grep -c . || true)
    if [ "$count" -ne 1 ]; then
        echo -e "  ${RED}✗${NC} Expected exactly one finalized container under '$dir', found $count" >&2
        exit 1
    fi
    printf '%s' "$found"
}

assert_no_partial() {
    local dir="$1" leftover
    leftover=$(containers_matching "$dir" partial)
    if [ -n "$leftover" ]; then
        echo -e "  ${RED}✗${NC} A '.partial' container survived a successful backup: $leftover"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} No '.partial' container left behind."
}

# Runs a command on a pseudo-terminal COLUMNS wide, reading this shell's
# input; no word of the command may hold a space, a comma, or a quote. Once
# that input ends, socat waits for the command rather than its default half
# second.
on_tty() {
    local columns="$1"
    shift
    socat -t 60 - "SYSTEM:stty cols $columns && exec $*,pty,setsid,ctty,echo=0"
}

# The widest progress line in OUTPUT; each is drawn from a carriage return
# to the code that erases the rest of the terminal line.
widest_progress_line() {
    printf '%s' "$1" | awk -v RS='\r' -v erase=$'\033[K' '
        { end = index($0, erase); if (end > widest + 1) widest = end - 1 }
        END { print widest + 0 }'
}


# --- 3. LIFECYCLE ---
test_report() {
    echo -e "${BLUE}::${NC} Phase 1: report"

    local output default_output bare_output critical_output comprehensive_output
    local critical_summary implicit_summary comprehensive_summary without_profile
    local critical_verbose comprehensive_verbose default_verbose summary_verbose
    local depth_zero depth_two depth_root summary_depth
    local critical_root_count comprehensive_root_count default_root_count
    local raw_status_calls captured_output default_total without_browser
    output=$("$MIGR" report)

    raw_status_calls=$(grep -nE 'printf\("Error: |printf\("Warning: ' \
        ../src/*.c || true)
    if [ -n "$raw_status_calls" ]; then
        echo -e "  ${RED}✗${NC} Raw Error/Warning printf call remains in src/"
        echo "$raw_status_calls"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Error/Warning output uses the status helpers."
    fi

    if captured_output=$(HOME="$TEST_DIR/missing-home" \
        "$MIGR" report --critical 2>&1); then
        echo -e "  ${RED}✗${NC} Missing HOME unexpectedly allowed report execution."
        exit 1
    elif [[ "$captured_output" == *$'\033['* ]]; then
        echo -e "  ${RED}✗${NC} Captured status output contains ANSI escape codes."
        echo "$captured_output"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Captured status output stays free of ANSI escape codes."
    fi

    assert_contains "$output" ".bashrc"
    assert_contains "$output" ".ssh"
    assert_contains "$output" "Documents"

    # Default entry points must select the same roots and presentation as critical.
    default_output="$output"
    bare_output=$("$MIGR")
    if [ "$default_output" = "$bare_output" ]; then
        echo -e "  ${GREEN}✓${NC} No-flag report output remains byte-for-byte stable."
    else
        echo -e "  ${RED}✗${NC} No-flag report output changed between default entry points."
        exit 1
    fi

    critical_output=$("$MIGR" report --critical)
    if [ "$default_output" != "$critical_output" ]; then
        echo -e "  ${RED}✗${NC} Default report differs from explicit critical report."
        exit 1
    fi
    assert_not_contains "$(included_part "$default_output")" "Projects"
    assert_contains "${default_output#*Not included}" "Projects"
    assert_contains "$default_output" "Desktop"
    assert_contains "$critical_output" "Dotfiles & Config"
    assert_contains "$critical_output" ".profile"
    assert_contains "$critical_output" ".local/share"
    assert_contains "$critical_output" "Firefox"
    browsers_part=${critical_output#*Browsers}
    assert_not_contains "${browsers_part%%$'\n\n'*}" ".profile"
    assert_not_contains "$critical_output" ".mozilla"
    assert_not_contains "$critical_output" "google-chrome"
    assert_contains "$critical_output" "Critical estimate"
    if [[ "$critical_output" == *"Dev Tools (re-downloadable)"* ]]; then
        echo -e "  ${RED}✗${NC} Critical scoped report included informational dev tools."
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Critical scoped report follows the real backup plan."
    fi

    depth_root="$HOME/Documents/report-depth"
    mkdir -p "$depth_root/level1/level2/leaf"
    printf 'depth root\n' > "$depth_root/root.txt"
    printf 'depth one\n' > "$depth_root/level1/file.txt"
    printf 'depth two\n' > "$depth_root/level1/level2/file.txt"
    printf 'depth leaf\n' > "$depth_root/level1/level2/leaf/file.txt"

    critical_verbose=$("$MIGR" report --critical -v)
    assert_contains "$critical_verbose" "($HOME/Documents)"
    assert_contains "$critical_verbose" "($depth_root)"
    assert_not_contains "$critical_verbose" "($depth_root/level1)"
    assert_not_contains "$critical_verbose" "($HOME/.ssh/config)"
    assert_not_contains "$critical_verbose" "Measuring:"
    critical_root_count=$(grep -F -c "($HOME/Documents)" <<<"$critical_verbose" || true)
    if [ "$critical_root_count" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} Critical verbose keeps one enriched line per root."
    else
        echo -e "  ${RED}✗${NC} Critical verbose printed the Documents root $critical_root_count times."
        exit 1
    fi
    comprehensive_verbose=$("$MIGR" report --comprehensive -v)
    assert_contains "$comprehensive_verbose" "($HOME/Documents)"
    assert_contains "$comprehensive_verbose" "($depth_root)"
    assert_not_contains "$comprehensive_verbose" "Measuring:"
    comprehensive_root_count=$(grep -F -c "($HOME/Documents)" <<<"$comprehensive_verbose" || true)
    if [ "$comprehensive_root_count" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} Comprehensive verbose keeps one enriched line per root."
    else
        echo -e "  ${RED}✗${NC} Comprehensive verbose printed the Documents root $comprehensive_root_count times."
        exit 1
    fi
    default_verbose=$("$MIGR" report -v)
    if [ "$default_verbose" != "$critical_verbose" ]; then
        echo -e "  ${RED}✗${NC} Default verbose report differs from explicit critical report."
        exit 1
    fi
    assert_contains "$default_verbose" "($HOME/Documents)"
    assert_contains "$default_verbose" "($depth_root)"
    assert_not_contains "$default_verbose" "Measuring:"
    default_root_count=$(grep -F -c "($HOME/Documents)" <<<"$default_verbose" || true)
    if [ "$default_root_count" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} Default verbose keeps one enriched line per root."
    else
        echo -e "  ${RED}✗${NC} Default verbose printed the Documents root $default_root_count times."
        exit 1
    fi

    depth_zero=$("$MIGR" report --critical --max-depth=0)
    assert_contains "$depth_zero" "($HOME/Documents)"
    assert_not_contains "$depth_zero" "($depth_root)"
    depth_two=$("$MIGR" report --critical --max-depth=2)
    assert_contains "$depth_two" "($depth_root)"
    assert_contains "$depth_two" "($depth_root/level1)"
    assert_not_contains "$depth_two" "($depth_root/level1/level2)"
    assert_fails_with "Error: --max-depth must be a non-negative integer." \
        "$MIGR" report --critical --max-depth=garbage
    assert_fails_with "Error: --max-depth must be a non-negative integer." \
        "$MIGR" report --critical --max-depth=-1
    assert_fails_with "Error: --max-depth must be a non-negative integer." \
        "$MIGR" report --critical --max-depth=full
    assert_fails_with "Error: --max-depth applies only to 'report'." \
        "$MIGR" backup "$BACKUP_DIR" --max-depth=1
    assert_fails_with "Error: --max-depth applies only to 'report'." \
        "$MIGR" restore "$BACKUP_DIR" --max-depth=1
    rm -rf "$depth_root"

    # Make the profile contribution large enough that the human formatter cannot
    # round it away, then prove the live critical total changes when that root is
    # absent. Restore the small fixture before the remaining phases.
    printf '%4096s\n' '' > "$HOME/.profile"
    critical_summary=$("$MIGR" report --critical -s)
    implicit_summary=$("$MIGR" report --summary)
    default_total=$("$MIGR" | awk '/Critical estimate/ {print $NF}')
    if [ "$default_total" != "$critical_summary" ]; then
        echo -e "  ${RED}✗${NC} Default estimate disagrees with the critical summary."
        exit 1
    fi
    if [[ "$critical_summary" =~ ^[0-9]+(\.[0-9]+)?(B|K|M|G)$ ]] && \
       [ "$critical_summary" = "$implicit_summary" ]; then
        echo -e "  ${GREEN}✓${NC} Critical summary is exactly one line and is the default scoped summary."
    else
        echo -e "  ${RED}✗${NC} Critical summary format or implicit-scope default is wrong: '$critical_summary'"
        exit 1
    fi
    summary_verbose=$("$MIGR" report --critical -s -v)
    if [ "$summary_verbose" = "$critical_summary" ]; then
        echo -e "  ${GREEN}✓${NC} Summary suppresses verbose detail."
    else
        echo -e "  ${RED}✗${NC} Summary and summary+verbose outputs differ."
        exit 1
    fi
    summary_depth=$("$MIGR" report --critical -s --max-depth=2)
    if [ "$summary_depth" = "$critical_summary" ]; then
        echo -e "  ${GREEN}✓${NC} Summary suppresses an explicit max-depth breakdown."
    else
        echo -e "  ${RED}✗${NC} Summary and summary+max-depth outputs differ."
        exit 1
    fi
    mv "$HOME/.profile" "$HOME/.profile.report-test"
    without_profile=$("$MIGR" report --critical -s)
    default_total=$("$MIGR" report | awk '/Critical estimate/ {print $NF}')
    if [ "$default_total" != "$without_profile" ]; then
        echo -e "  ${RED}✗${NC} Default report disagrees after removing .profile."
        exit 1
    fi
    mv "$HOME/.profile.report-test" "$HOME/.profile"
    if [ "$critical_summary" != "$without_profile" ]; then
        echo -e "  ${GREEN}✓${NC} .profile contributes to the critical scoped total."
    else
        echo -e "  ${RED}✗${NC} .profile was not included in the critical scoped total."
        exit 1
    fi

    # Use a visible size delta to verify browser contents affect the estimate,
    # rather than merely checking that a browser heading is printed.
    printf '%65536s' '' > "$HOME/.mozilla/firefox/profile/report-size.bin"
    critical_summary=$("$MIGR" report --critical -s)
    default_total=$("$MIGR" | awk '/Critical estimate/ {print $NF}')
    rm "$HOME/.mozilla/firefox/profile/report-size.bin"
    without_browser=$("$MIGR" report --summary)
    if [ "$default_total" != "$critical_summary" ] || \
       [ "$without_browser" = "$critical_summary" ]; then
        echo -e "  ${RED}✗${NC} Browser contents are missing from the default critical estimate."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} Browser contents contribute to default and explicit critical totals."

    comprehensive_output=$("$MIGR" report --comprehensive)
    assert_contains "$comprehensive_output" "Comprehensive estimate"
    assert_contains "$comprehensive_output" "Desktop"
    assert_contains "$comprehensive_output" "Videos"
    assert_contains "$comprehensive_output" "Music"
    assert_not_contains "$(included_part "$comprehensive_output")" "Projects"
    assert_contains "${comprehensive_output#*Not included}" "Projects"
    assert_contains "$comprehensive_output" "Firefox"
    assert_not_contains "$comprehensive_output" ".mozilla"
    assert_not_contains "$comprehensive_output" "google-chrome"
    comprehensive_summary=$("$MIGR" report --comprehensive --summary)
    if [[ "$comprehensive_summary" =~ ^[0-9]+(\.[0-9]+)?(B|K|M|G)$ ]]; then
        echo -e "  ${GREEN}✓${NC} Comprehensive summary is only the formatted total."
    else
        echo -e "  ${RED}✗${NC} Comprehensive summary contains extra output: '$comprehensive_summary'"
        exit 1
    fi
}

test_dry_run() {
    echo -e "${BLUE}::${NC} Phase 2: --dry-run"

    local output plain_output verbose_output
    output=$("$MIGR" backup "$BACKUP_DIR" -n 2>&1)

    assert_contains "$output" "Dry run"

    # The preview must name the payload addresses the live run would use, and
    # must not invent a container name: the "-N" suffix is only settled when a
    # container is actually claimed.
    assert_contains "$output" "data/Documents"
    assert_contains "$output" "data/settings/bashrc"
    assert_contains "$output" "Would write manifest.txt"
    if [[ "$output" == *".partial"* ]]; then
        echo -e "  ${RED}✗${NC} Dry run named a specific container it cannot know yet"
        echo "$output"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Preview does not claim a specific container name."
    fi

    # override shell behavior of treating an empty query as literal string
    # to prevent false positives when no backup dirs exist yet
    shopt -s nullglob
    backup_dirs=("$BACKUP_DIR"/migr-*)
    shopt -u nullglob # reset to default behavior
    if [ "${#backup_dirs[@]}" -gt 0 ]; then
        echo -e "  ${RED}✗${NC} Dry run wrote files to disk!"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} No files written to disk."
    fi

    plain_output="$output"
    verbose_output=$("$MIGR" backup "$BACKUP_DIR" -n -v 2>&1)
    if [ "$plain_output" = "$verbose_output" ]; then
        echo -e "  ${GREEN}✓${NC} Native dry-run is unchanged by verbose."
    else
        echo -e "  ${RED}✗${NC} Native dry-run changed under verbose."
        exit 1
    fi
}

test_conf_public_wiring() {
    echo -e "${BLUE}::${NC} Phase 2b: conf public command and automatic loading"

    local config_dir="$HOME/.config/migr"
    local config_file="$config_dir/migr.conf"
    if [ -e "$config_file" ] || [ -e "$config_dir" ]; then
        echo -e "  ${RED}✗${NC} Scoped report/dry-run created configuration as a side effect."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} Scoped report and backup preview leave missing configuration absent."

    EDITOR=true VISUAL= "$MIGR" conf
    assert_file_exists "$config_file"
    if [ "$(stat -c '%a' "$config_dir")" = "700" ] &&
       [ "$(stat -c '%a' "$config_file")" = "600" ] &&
       grep -q '^\[critical\]$' "$config_file" &&
       grep -q '^\[comprehensive\]$' "$config_file"; then
        echo -e "  ${GREEN}✓${NC} First conf creates the private empty template."
    else
        echo -e "  ${RED}✗${NC} First conf did not create the expected private template."
        exit 1
    fi

    assert_fails_with "Error: 'conf' takes no arguments." "$MIGR" conf extra
    assert_fails_with "Error: 'conf' does not accept backup/report options." "$MIGR" conf -v
    assert_succeeds_with "Commands:" "$MIGR" conf --help

    cat > "$config_file" <<'EOF'
[critical]
    [exclude]
Downloads
EOF
    local report_output dry_output
    report_output=$("$MIGR" report --critical -v)
    assert_contains "$report_output" "Scope config: $config_file (1 configured rule)"
    assert_not_contains "$report_output" "($HOME/Downloads)"
    dry_output=$("$MIGR" backup "$BACKUP_DIR" --dry-run 2>&1)
    assert_contains "$dry_output" "Scope config: $config_file (1 configured rule)"
    assert_contains "$dry_output" "Selection policy"
    assert_contains "$dry_output" "Excludes: $HOME/Downloads"

    cat > "$config_file" <<'EOF'
[critical]

[comprehensive]
    [exclude]
Documents
EOF
    report_output=$("$MIGR" report --critical -v)
    assert_contains "$report_output" "Scope config: $config_file (1 configured rule)"
    assert_contains "$report_output" "($HOME/Documents)"
    dry_output=$("$MIGR" backup "$BACKUP_DIR" --dry-run 2>&1)
    assert_contains "$dry_output" "Scope config: $config_file (1 configured rule)"
    assert_contains "$dry_output" "No active exclusions for this scope."
    assert_not_contains "$dry_output" "Excludes: $HOME/Documents"

    mkdir -p "$HOME/ConfiguredOnly"
    cat > "$config_file" <<'EOF'
[critical]
    [include]
ConfiguredOnly

[comprehensive]
EOF
    report_output=$("$MIGR" report --comprehensive -v)
    assert_contains "$report_output" "Scope config: $config_file (1 configured rule)"
    assert_contains "$report_output" "($HOME/ConfiguredOnly)"

    cat > "$config_file" <<'EOF'
[critical]
broken-value
EOF
    assert_fails_with "path outside include/exclude section" "$MIGR"
    assert_fails_with "path outside include/exclude section" "$MIGR" report --comprehensive

    local blocked_dest="$TEST_DIR/conf-blocked-dest"
    assert_fails_with "path outside include/exclude section" "$MIGR" backup "$blocked_dest"
    if [ -e "$blocked_dest" ]; then
        echo -e "  ${RED}✗${NC} Malformed config reached destination mutation."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} Malformed config fails scoped backup before destination creation."

    local explicit_source="$TEST_DIR/conf-explicit-source"
    local explicit_dest="$TEST_DIR/conf-explicit-dest"
    mkdir -p "$explicit_source" "$explicit_dest"
    printf 'config bypass\n' > "$explicit_source/file.txt"
    local explicit_output
    explicit_output=$("$MIGR" backup "$explicit_dest/" "$explicit_source" 2>&1)
    if grep -q '//' <<<"$explicit_output"; then
        echo -e "  ${RED}✗${NC} A destination typed with a trailing slash printed a double slash."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} A destination typed with a trailing slash prints single slashes."
    local explicit_container
    explicit_container=$(sole_final_container "$explicit_dest")
    assert_succeeds_with "Dry run mode enabled" "$MIGR" restore "$explicit_container" --dry-run
    assert_succeeds_with "Dry run mode enabled" "$MIGR" restore "$explicit_container" --dry-run --no-verify
    if [ "$(id -u)" -ne 0 ]; then
        assert_succeeds_with "Note: the real restore needs root. Run it with sudo." \
            "$MIGR" restore "$explicit_container" --dry-run
    fi

    # Without SOURCE, restore and verify use the backup they run in: the
    # current directory, else the one the binary was copied into.
    local migr_path in_backup_container
    migr_path=$(realpath "$MIGR")
    in_backup_container=$(realpath "$explicit_container")
    assert_succeeds_with "Restoring from: $in_backup_container" \
        bash -c 'cd "$1" && "$2" restore --dry-run' _ "$explicit_container" "$migr_path"
    local verify_here_out
    verify_here_out=$(cd "$explicit_container" && "$migr_path" verify 2>&1 || true)
    assert_contains "$verify_here_out" "in $in_backup_container"
    cp "$migr_path" "$explicit_container/migr"
    assert_succeeds_with "Restoring from: $in_backup_container" \
        bash -c 'cd "$1" && "$2" restore --dry-run' _ "$TEST_DIR" "$explicit_container/migr"
    rm "$explicit_container/migr"
    assert_fails_with "Usage: ./migr restore <SOURCE>" \
        bash -c 'cd "$1" && "$2" restore --dry-run' _ "$TEST_DIR" "$migr_path"
    assert_succeeds_with "Commands:" "$MIGR" --help

    set +e
    EDITOR=true VISUAL= "$MIGR" conf >/dev/null 2>&1
    local invalid_conf_rc=$?
    set -e
    if [ "$invalid_conf_rc" -ne 0 ]; then
        echo -e "  ${GREEN}✓${NC} conf opens an existing invalid file and validates it after the editor exits."
    else
        echo -e "  ${RED}✗${NC} conf accepted invalid syntax after editing."
        exit 1
    fi

    cat > "$config_file" <<'EOF'
# Includes in critical also apply to comprehensive; do not repeat them.
# Excludes apply only to their own scope. Repeat them to exclude from both.
# Excludes win over includes. Paths are HOME-relative unless absolute.
[critical]
    [include]

    [exclude]

[comprehensive]
    [include]

    [exclude]
EOF
}

test_backup() {
    echo -e "${BLUE}::${NC} Phase 3: backup"

    local output
    # -v needed: without it, individual filenames are not printed
    output=$("$MIGR" backup "$BACKUP_DIR" -v 2>&1)

    assert_contains "$output" "Finalizing (syncing to disk)..."
    assert_contains "$output" "Backup complete"
    assert_contains "$output" ".bashrc"
    assert_contains "$output" ".ssh"
    assert_contains "$output" ".gitconfig"

    # Exactly one finalized container, and nothing left in progress.
    local actual_backup
    actual_backup=$(sole_final_container "$BACKUP_DIR")
    assert_no_partial "$BACKUP_DIR"

    # Every captured object is addressed by its manifest root id under data/.
    assert_file_exists "$actual_backup/data/Documents/note.txt"
    assert_file_exists "$actual_backup/data/Desktop/keep.txt"
    assert_file_exists "$actual_backup/data/settings/ssh/config"
    assert_file_exists "$actual_backup/data/settings/bashrc"
    assert_file_exists "$actual_backup/data/settings/bash-profile"
    assert_file_exists "$actual_backup/data/settings/zshrc"
    assert_file_exists "$actual_backup/data/settings/tmux-conf"
    assert_file_exists "$actual_backup/data/settings/config/some-marker-file"
    assert_file_exists "$actual_backup/data/settings/local-share/some-marker-file"
    assert_file_exists "$actual_backup/data/settings/local-state/some-marker-file"
    assert_file_exists "$actual_backup/data/settings/local-bin/some-marker-tool"
    assert_file_exists "$actual_backup/data/settings/local-lib/some-marker-app/some-marker-file"

    if [ -p "$actual_backup/data/Documents/events.fifo" ]; then
        echo -e "  ${GREEN}✓${NC} FIFO preserved as a FIFO."
    else
        echo -e "  ${RED}✗${NC} FIFO not copied as a FIFO"
        exit 1
    fi

    # verify symlink was faithfully copied as a symlink, not a regular file
    if [ -L "$actual_backup/data/Documents/shortcut" ]; then
        echo -e "  ${GREEN}✓${NC} Symlink preserved."
    else
        echo -e "  ${RED}✗${NC} Symlink not copied as symlink"
        exit 1
    fi

    # the absolute symlink must actually have been copied — otherwise the source-mode
    # check below passes vacuously (nothing was there to mutate the target through)
    if [ -L "$actual_backup/data/Documents/cfg-link" ] && \
       [ "$(readlink "$actual_backup/data/Documents/cfg-link")" = "$HOME/.ssh/config" ]; then
        echo -e "  ${GREEN}✓${NC} Absolute symlink copied with target intact."
    else
        echo -e "  ${RED}✗${NC} cfg-link not copied as a symlink to $HOME/.ssh/config"
        exit 1
    fi

    # backing up an absolute symlink must not chmod its target: the source .ssh/config
    # must still be 0600, not 0777 (regression for the symlink source-mutation bug)
    local cfg_mode
    cfg_mode=$(stat -c '%a' "$HOME/.ssh/config")
    if [ "$cfg_mode" = "600" ]; then
        echo -e "  ${GREEN}✓${NC} Symlink target permissions unchanged (source not mutated)."
    else
        echo -e "  ${RED}✗${NC} Backup mutated symlink target: .ssh/config is now $cfg_mode, expected 600"
        exit 1
    fi

    # Firefox remains independent, while Chromium-family data is owned by the
    # broader persistent .config root and must not be duplicated.
    assert_file_exists "$actual_backup/data/settings/firefox/firefox/profile/places.sqlite"
    assert_file_exists "$actual_backup/data/settings/config/google-chrome/Default/Preferences"
    if [ -e "$actual_backup/data/settings/google-chrome" ]; then
        echo -e "  ${RED}✗${NC} Chrome was copied a second time as a separate root"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Chrome is captured once through the .config owner."
    fi

    if [ -e "$actual_backup/data/Projects" ]; then
        echo -e "  ${RED}✗${NC} Projects should not be a built-in backup root"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Projects is absent from the built-in critical payload."
    fi

    # manifest.txt is the versioned format, and it is a control artifact: it and
    # packages.txt live at the container root, never inside the payload namespace
    assert_file_exists "$actual_backup/manifest.txt"
    assert_file_exists "$actual_backup/packages.txt"
    if head -1 "$actual_backup/manifest.txt" | grep -q '^MIGR_MANIFEST$' && \
       grep -q '^ROOT ID=XDG_DOCUMENTS_DIR POLICY=XDG ' "$actual_backup/manifest.txt"; then
        echo -e "  ${GREEN}✓${NC} manifest.txt is a versioned manifest carrying the root table."
    else
        echo -e "  ${RED}✗${NC} manifest.txt is not a versioned manifest!"
        cat "$actual_backup/manifest.txt"
        exit 1
    fi

    if [ -e "$actual_backup/data/manifest.txt" ] || [ -e "$actual_backup/data/packages.txt" ]; then
        echo -e "  ${RED}✗${NC} A control artifact leaked into the payload namespace"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Controls stay at the container root, out of data/."
    fi

    local no_code_target="$TEST_DIR/no-code-backup"
    mkdir -p "$no_code_target"
    local no_code_output
    no_code_output=$(PATH="$STUB_DIR" "$MIGR" backup "$no_code_target" --critical 2>&1)
    assert_contains "$no_code_output" "Backup complete"
    assert_contains "$no_code_output" \
        "Note: no VS Code extension list was captured for this backup."
    local no_code_backup
    no_code_backup=$(sole_final_container "$no_code_target")
    if [ -e "$no_code_backup/vs-code-extensions.txt" ]; then
        echo -e "  ${RED}✗${NC} VS Code extension snapshot exists even though code was unavailable"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Missing code leaves no VS Code extension snapshot and does not fail backup."
    fi

    # The backup itself given as the destination is refused, naming the folder
    # that holds it, and nothing is written into it.
    local container_entries refusal
    container_entries=$(ls -A "$actual_backup")
    refusal="is a migr backup itself; to update it, give the folder that holds it: $(realpath "$BACKUP_DIR")."
    assert_fails_with "$refusal" "$MIGR" backup "$actual_backup"
    assert_fails_with "$refusal" "$MIGR" backup "$actual_backup/" -n
    if [ "$(ls -A "$actual_backup")" = "$container_entries" ]; then
        echo -e "  ${GREEN}✓${NC} A refused backup into a backup leaves it as it was."
    else
        echo -e "  ${RED}✗${NC} Refused backup into a backup changed its entries"
        exit 1
    fi
}

test_shell_history_consent() {
    echo -e "${BLUE}::${NC} Phase 3b: shell-history backup consent"

    local history_root="$TEST_DIR/history-consent"
    local history_home="$history_root/home"
    local decline_target="$history_root/decline"
    local accept_target="$history_root/accept"
    mkdir -p "$history_home" "$decline_target" "$accept_target"
    printf 'accidental-token\n' > "$history_home/.bash_history"
    printf 'another-secret\n' > "$history_home/.zsh_history"

    local output
    output=$(printf 'n\n' | env HOME="$history_home" \
        "$MIGR" backup "$decline_target" --critical 2>&1)
    assert_contains "$output" ".bash_history, .zsh_history"
    assert_contains "$output" "[Y/n]"
    assert_contains "$output" "Backup cancelled; no container was created."
    if find "$decline_target" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
        echo -e "  ${RED}✗${NC} Declined history backup created a container."
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Declined history backup creates no container."
    fi

    output=$(printf 'y\n' | env HOME="$history_home" \
        "$MIGR" backup "$accept_target" --critical 2>&1)
    assert_contains "$output" ".bash_history, .zsh_history"
    assert_contains "$output" "Backup complete"
    local actual_backup
    actual_backup=$(sole_final_container "$accept_target")
    assert_file_exists "$actual_backup/data/settings/bash-history"
    assert_file_exists "$actual_backup/data/settings/zsh-history"
}

test_restore() {
    echo -e "${BLUE}::${NC} Phase 4: restore"

    # wipe home to simulate a fresh system
    rm -rf "$HOME"
    mkdir -p "$HOME"

    # restore() takes the container created by backup, not $BACKUP_DIR itself
    local actual_backup
    actual_backup=$(sole_final_container "$BACKUP_DIR")

    # remove packages.txt so restore skips the sudo package install step
    rm -f "$actual_backup/packages.txt"

    local output
    # restore() calls confirm_action() — pipe "y" to mock user interaction
    output=$(echo "y" | "$MIGR" restore "$actual_backup" 2>&1)

    assert_contains "$output" "Restore complete"
    assert_not_contains "$output" $'\rRestored '

    # A clean backup and restore keep no log (D79).
    assert_not_contains "$output" "Log: "
    if [ -e "$HOME/.local/state/migr" ] || [ -e "$actual_backup/logs" ]; then
        echo -e "  ${RED}✗${NC} A clean run left a log behind."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} A clean backup and restore leave no log."

    # A restore that fails keeps its log and says where.
    local log_home="$TEST_DIR/log_home"
    mkdir -p "$log_home/Documents"
    ln -s /etc/hostname "$log_home/Documents/note.txt"
    local failed_output failed_rc log_file
    set +e
    failed_output=$(echo "y" | HOME="$log_home" "$MIGR" restore "$actual_backup" 2>&1)
    failed_rc=$?
    set -e
    log_file=$(printf '%s\n' "$failed_output" | sed -n 's/^Log: //p')
    if [ "$failed_rc" -eq 2 ] &&
       [[ "$log_file" == "$log_home/.local/state/migr/restore-"*.log ]] &&
       grep -q "^migr run started" "$log_file" &&
       grep -qF "$(printf '%s\n' "$failed_output" | grep '^Error' | head -1)" "$log_file"; then
        echo -e "  ${GREEN}✓${NC} A failed restore keeps its log, with what it printed."
    else
        echo -e "  ${RED}✗${NC} A failed restore did not keep its log (exit $failed_rc)."
        echo "$failed_output"
        exit 1
    fi
    rm -rf "$log_home"

    # A destination symlink is refused by name: a file, a restore root, or a
    # folder on the way to one.
    assert_contains "$failed_output" \
        "$log_home/Documents/note.txt is a symbolic link"
    local link_home="$TEST_DIR/link_home" link_case
    for link_case in .ssh .local; do
        rm -rf "$link_home"
        mkdir -p "$link_home" "$TEST_DIR/link_target"
        ln -s "$TEST_DIR/link_target" "$link_home/$link_case"
        set +e
        failed_output=$(echo "y" | HOME="$link_home" "$MIGR" restore "$actual_backup" 2>&1)
        failed_rc=$?
        set -e
        if [ "$failed_rc" -ne 2 ]; then
            echo -e "  ${RED}✗${NC} A restore through $link_case did not fail."
            exit 1
        fi
        assert_contains "$failed_output" \
            "$link_home/$link_case is a symbolic link, which restore does not write through"
    done
    rm -rf "$link_home" "$TEST_DIR/link_target"

    assert_file_exists "$HOME/Documents/note.txt"
    assert_file_exists "$HOME/Desktop/keep.txt"
    assert_file_exists "$HOME/.ssh/config"
    assert_file_exists "$HOME/.bashrc"
    assert_file_exists "$HOME/.config/some-marker-file"
    assert_file_exists "$HOME/.local/share/some-marker-file"
    assert_file_exists "$HOME/.local/state/some-marker-file"
    assert_file_exists "$HOME/.local/bin/some-marker-tool"
    assert_file_exists "$HOME/.local/lib/some-marker-app/some-marker-file"

    if [ -p "$HOME/Documents/events.fifo" ]; then
        echo -e "  ${GREEN}✓${NC} FIFO restored as a FIFO."
    else
        echo -e "  ${RED}✗${NC} FIFO not restored as a FIFO: '$HOME/Documents/events.fifo'"
        exit 1
    fi

    # nested browser profiles must restore to the correct location, 
    # not $HOME/firefox or $HOME/google-chrome
    assert_file_exists "$HOME/.mozilla/firefox/profile/places.sqlite"
    assert_file_exists "$HOME/.config/google-chrome/Default/Preferences"
}

test_packages() {
    echo -e "${BLUE}::${NC} Phase 5: packages"

    # A package build root, such as Fedora's mock, has no package manager:
    # there is no real listing to check.
    if ! PATH="$REAL_PATH" command -v dnf apt-mark pacman >/dev/null; then
        echo -e "  ${BLUE}↷${NC} skipped: no package manager is installed."
        return
    fi

    local pkg_backup="$TEST_DIR/package-backup"
    mkdir -p "$pkg_backup"
    # The one phase that runs the distribution's genuine listing command: every
    # assertion below is about what that command actually produces, so a stub
    # here would assert nothing at all.
    PATH="$REAL_PATH" "$MIGR" backup "$pkg_backup"

    local actual_backup
    actual_backup=$(sole_final_container "$pkg_backup")
    local pkg_file="$actual_backup/packages.txt"

    assert_file_exists "$pkg_file"

    # The listing command differs per distribution, but the file it produces must not:
    # one bare package name per line, everywhere. Restore reads the same format no
    # matter which distro wrote the backup, so a per-distro quirk in the query would
    # break restore silently. These checks are the format contract.

    local line_count
    line_count=$(wc -l < "$pkg_file")

    # A query format that emits no line separators still produces a non-empty file,
    # one record long — so count lines, not bytes. Even a minimal build root has more
    # than one package installed by hand.
    if [ "$line_count" -ge 2 ]; then
        echo -e "  ${GREEN}✓${NC} Package list has $line_count lines."
    else
        echo -e "  ${RED}✗${NC} Only $line_count line(s) — export likely collapsed into one record."
        echo "  First 200 bytes:"
        head -c 200 "$pkg_file"
        exit 1
    fi

    # A version column (pacman -Qe) or a status column (dpkg --get-selections) both
    # appear as a second field. Bare names never contain whitespace.
    if grep -qE '[[:space:]]' "$pkg_file"; then
        echo -e "  ${RED}✗${NC} Lines contain whitespace — expected bare names, got:"
        grep -nE '[[:space:]]' "$pkg_file" | head -3
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Every line is a bare package name."
    fi

    # A blank line would become an empty install argument during restore.
    if grep -qE '^$' "$pkg_file"; then
        echo -e "  ${RED}✗${NC} Package list contains blank lines."
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} No blank lines."
    fi

    # Nothing is named this. A line this long means records ran together.
    if awk 'length($0) > 100 { exit 1 }' "$pkg_file"; then
        echo -e "  ${GREEN}✓${NC} No implausibly long entries."
    else
        echo -e "  ${RED}✗${NC} A line exceeds 100 characters — records likely ran together."
        exit 1
    fi

    # An architecture suffix normally means the query printed full NEVRA (rpm -qa)
    # rather than names. Such lines are well-formed, so none of the checks above notice
    # them, yet they are useless on the target system.
    #
    # This cannot be an outright ban: a few packages genuinely carry one in their name.
    # Fedora's akmod-built kernel modules are the known case — kmod-nvidia is literally
    # named kmod-nvidia-<kernel version>.x86_64. So compare proportions instead. A
    # correct export has a handful at most; a NEVRA export has essentially all of them.
    local suffixed
    suffixed=$(grep -cE '\.(x86_64|noarch|i686|aarch64|armv7hl)$' "$pkg_file" || true)

    if [ "$((suffixed * 10))" -gt "$line_count" ]; then
        echo -e "  ${RED}✗${NC} $suffixed of $line_count entries carry architecture suffixes — query is printing NEVRA, not names:"
        grep -nE '\.(x86_64|noarch|i686|aarch64|armv7hl)$' "$pkg_file" | head -3
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Architecture suffixes within normal range ($suffixed of $line_count)."
    fi

    # The checks above cannot know what a valid name looks like on a distribution this
    # suite has never run on. Print a sample so a human can confirm the shape — this is
    # the point of running the suite inside an Ubuntu or Arch VM.
    echo -e "  ${BLUE}i${NC} First 3 entries (confirm these look like package names):"
    head -3 "$pkg_file" | sed 's/^/      /'
}

test_error_propagation() {
    echo -e "${BLUE}::${NC} Phase 6: an item that cannot be read"

    # A 0000 file is denied even to its owner, so the copy's open() fails — a durable
    # failure that (unlike a FIFO) stays a failure after special-file support lands.
    # Root bypasses permission bits, so the reproduction only holds as a normal user.
    if [ "$(id -u)" -eq 0 ]; then
        echo -e "  ${BLUE}i${NC} Skipped (root bypasses 0000 permissions)."
        return
    fi

    local err_backup="$TEST_DIR/backup_err"
    mkdir -p "$err_backup"
    echo "unreadable" > "$HOME/locked.txt"
    chmod 000 "$HOME/locked.txt"

    local output rc
    # `if` suppresses set -e; output is captured whether the command exits 0 or not
    if output=$("$MIGR" backup "$err_backup" "$HOME/locked.txt" 2>&1); then rc=0; else rc=$?; fi
    chmod 644 "$HOME/locked.txt"  # restore so teardown and later phases are unaffected

    # The backup goes on past it, lists it, and exits 1 (D109).
    if [ "$rc" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} An item that cannot be read exits 1."
    else
        echo -e "  ${RED}✗${NC} An item that cannot be read exited $rc, not 1!"
        echo "$output"
        exit 1
    fi

    if [[ "$output" != *"Could not read 1 item"*"locked.txt: open it: Permission denied"* ]]; then
        echo -e "  ${RED}✗${NC} The item was not listed with what failed."
        echo "$output"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} The item is listed with what failed and why."

    if [ ! -d "$err_backup/migr-$(id -un)" ]; then
        echo -e "  ${RED}✗${NC} The backup was not published."
        ls -la "$err_backup"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} The backup is published."

    if ! grep -q "^Could not back up: .*locked.txt: open it: Permission denied" \
            "$err_backup/migr-$(id -un)"/logs/*.log ||
       ! grep -q "errno 13 (EACCES)" "$err_backup/migr-$(id -un)"/logs/*.log; then
        echo -e "  ${RED}✗${NC} The log in the backup does not list the item with its errno."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} The log in the backup lists it with its errno."
}

test_comprehensive() {
    echo -e "${BLUE}::${NC} Phase 7: backup --comprehensive"

    local comp_backup="$TEST_DIR/backup_comprehensive"
    mkdir -p "$comp_backup"

    # Videos and Music are comprehensive-only, so recreate them after the
    # critical restore and use them to prove the wider scope ran.
    mkdir -p "$HOME/Videos" "$HOME/Music"
    echo "video" > "$HOME/Videos/clip.txt"
    echo "music" > "$HOME/Music/song.txt"

    local output
    output=$("$MIGR" backup "$comp_backup" --comprehensive 2>&1)

    assert_contains "$output" "Backup complete"
    # Sections without verbose lines under them print no heading, and no
    # section leaves an empty line of its own behind.
    assert_not_contains "$output" "Main Directories"
    if [[ "$output" == *$'\n\n\n'* ]]; then
        echo -e "  ${RED}✗${NC} Backup output has two empty lines in a row."
        echo "$output"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} Backup output has no empty headings or doubled empty lines."

    local actual_backup
    actual_backup=$(sole_final_container "$comp_backup")

    # Desktop is already critical; Videos and Music distinguish comprehensive.
    assert_file_exists "$actual_backup/data/Desktop"
    assert_file_exists "$actual_backup/data/Videos/clip.txt"
    assert_file_exists "$actual_backup/data/Music/song.txt"
    assert_file_exists "$actual_backup/data/Documents"
}

test_explicit_paths() {
    echo -e "${BLUE}::${NC} Phase 8: backup <PATH...>"

    local paths_backup="$TEST_DIR/backup_paths"
    mkdir -p "$paths_backup"

    local output
    output=$("$MIGR" backup "$paths_backup" "$HOME/Documents" 2>&1)

    assert_contains "$output" "Backup complete"

    local actual_backup
    actual_backup=$(sole_final_container "$paths_backup")

    # the one requested root, under its ordinal identity
    assert_file_exists "$actual_backup/data/Documents/note.txt"

    # dotfiles must be absent — explicit-paths mode makes no assumptions
    if [ -e "$actual_backup/data/settings/bashrc" ]; then
        echo -e "  ${RED}✗${NC} .bashrc should not be in an explicit-paths backup"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Dotfiles correctly excluded from explicit-paths backup."
    fi

    # packages.txt must be absent
    if [ -e "$actual_backup/packages.txt" ]; then
        echo -e "  ${RED}✗${NC} packages.txt should not be in an explicit-paths backup"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} packages.txt correctly excluded from explicit-paths backup."
    fi

    # manifest.txt, by contrast, is mandatory in every mode: it carries the
    # format version, representation and root table, so without it the
    # container is not restorable at all.
    assert_file_exists "$actual_backup/manifest.txt"
    if grep -q '^ROOT ID=EXPLICIT_0 POLICY=HOME_RELATIVE ' "$actual_backup/manifest.txt"; then
        echo -e "  ${GREEN}✓${NC} The explicit root is recorded with its restore policy."
    else
        echo -e "  ${RED}✗${NC} Explicit root missing from the manifest root table"
        cat "$actual_backup/manifest.txt"
        exit 1
    fi

    # Two explicit roots that share a basename are distinct roots, and a
    # trailing slash does not flatten a directory into another root's place.
    local trailing_backup="$TEST_DIR/backup_paths_trailing"
    mkdir -p "$HOME/dir_a" "$HOME/dir_b" "$trailing_backup"
    echo A > "$HOME/dir_a/same.txt"
    echo B > "$HOME/dir_b/same.txt"

    output=$("$MIGR" backup "$trailing_backup" "$HOME/dir_a/same.txt" "$HOME/dir_b/" 2>&1)
    assert_contains "$output" "Backup complete"

    local trailing_actual
    trailing_actual=$(sole_final_container "$trailing_backup")
    if [ "$(cat "$trailing_actual/data/same.txt")" = "A" ] && \
       [ "$(cat "$trailing_actual/data/dir_b/same.txt")" = "B" ]; then
        echo -e "  ${GREEN}✓${NC} Trailing slash preserved both explicit items."
    else
        echo -e "  ${RED}✗${NC} Trailing slash caused explicit items to overwrite or merge."
        exit 1
    fi

    # The same basename twice, from different directories: previously refused
    # because a flat layout could not represent it, now two separate roots.
    local samename_backup="$TEST_DIR/backup_paths_samename"
    mkdir -p "$samename_backup"
    output=$("$MIGR" backup "$samename_backup" "$HOME/dir_a/same.txt" "$HOME/dir_b/same.txt" 2>&1)
    assert_contains "$output" "Backup complete"

    local samename_actual
    samename_actual=$(sole_final_container "$samename_backup")
    if [ "$(cat "$samename_actual/data/same.txt")" = "A" ] && \
       [ "$(cat "$samename_actual/data/same.txt-2")" = "B" ]; then
        echo -e "  ${GREEN}✓${NC} Same-basename explicit roots are kept apart as same.txt and same.txt-2."
    else
        echo -e "  ${RED}✗${NC} Same-basename explicit roots collided"
        exit 1
    fi
}

test_errors() {
    echo -e "${BLUE}::${NC} Phase 9: error paths"

    # missing required arguments
    assert_exits_nonzero "$MIGR" backup
    assert_exits_nonzero "$MIGR" restore
    assert_exits_nonzero "$MIGR" restore /nonexistent/path

    # unrecognised command word
    assert_exits_nonzero "$MIGR" bogus

    # the two scope flags are mutually exclusive
    assert_exits_nonzero "$MIGR" backup "$BACKUP_DIR" --critical --comprehensive

    # a scope flag cannot be combined with explicit paths
    assert_exits_nonzero "$MIGR" backup "$BACKUP_DIR" --comprehensive "$HOME/Documents"

    # scope flags apply to backup only
    assert_exits_nonzero "$MIGR" restore "$BACKUP_DIR" --comprehensive

    # summary is a report-only presentation mode
    assert_exits_nonzero "$MIGR" backup "$BACKUP_DIR" --summary
    assert_exits_nonzero "$MIGR" restore "$BACKUP_DIR" --summary

    # dry-run is a backup/restore-only presentation mode
    assert_fails_with "Error: --dry-run applies only to 'backup' or 'restore'." \
        "$MIGR" report --dry-run
    assert_fails_with "Error: --dry-run applies only to 'backup' or 'restore'." \
        "$MIGR" --dry-run

    # include-self is meaningful only for backup, and help documents the
    # static-binary prerequisite before a real backup can refuse it.
    assert_fails_with "Error: --include-self applies only to 'backup'." \
        "$MIGR" report --include-self
    assert_fails_with "Error: --include-self applies only to 'backup'." \
        "$MIGR" restore "$BACKUP_DIR" --include-self
    assert_succeeds_with "--include-self" "$MIGR" --help

    # include-network-config is meaningful only for backup.
    assert_fails_with "Error: --include-network-config applies only to 'backup'." \
        "$MIGR" report --include-network-config
    assert_fails_with "Error: --include-network-config applies only to 'backup'." \
        "$MIGR" restore "$BACKUP_DIR" --include-network-config
    assert_succeeds_with "--include-network-config" "$MIGR" --help

    # post-copy verification is a restore-only policy; preflight still runs
    # under --dry-run even though there is no copied destination to verify.
    assert_fails_with "Error: --no-verify applies only to 'restore'." \
        "$MIGR" report --no-verify
    assert_fails_with "Error: --no-verify applies only to 'restore'." \
        "$MIGR" backup "$BACKUP_DIR" --no-verify
    assert_succeeds_with "--no-verify" "$MIGR" --help

    # backup and restore need root; their dry runs and the other commands do not
    if [ "$(id -u)" -ne 0 ]; then
        assert_fails_with "Error: 'backup' needs root. Rerun the same migr command with sudo." \
            ../migr backup "$BACKUP_DIR"
        assert_fails_with "Error: 'restore' needs root. Rerun the same migr command with sudo." \
            ../migr restore "$BACKUP_DIR"
        assert_succeeds_with "Dry run complete" \
            ../migr backup "$BACKUP_DIR" --dry-run
    fi

    # commands that take exactly one positional reject extras
    assert_exits_nonzero "$MIGR" restore "$BACKUP_DIR" /tmp/extra
    assert_fails_with "Usage: ./migr verify <SOURCE>" \
        "$MIGR" verify "$BACKUP_DIR" /tmp/extra

    # verify checks an existing backup and takes no backup/restore options
    assert_fails_with "Usage: ./migr verify <SOURCE>" "$MIGR" verify
    assert_fails_with "Error: --dry-run applies only to 'backup' or 'restore'." \
        "$MIGR" verify "$BACKUP_DIR" --dry-run
    assert_fails_with "Error: --no-verify applies only to 'restore'." \
        "$MIGR" verify "$BACKUP_DIR" --no-verify
    assert_succeeds_with "verify [SOURCE]" "$MIGR" --help

    # repair mends one backup in place and takes no PATH
    assert_fails_with "Usage: ./migr repair <SOURCE>" "$MIGR" repair
    assert_fails_with "takes no PATH" "$MIGR" repair "$BACKUP_DIR" /tmp
    assert_fails_with "Error: --dry-run applies only to 'backup' or 'restore'." \
        "$MIGR" repair "$BACKUP_DIR" --dry-run
    assert_succeeds_with "repair [SOURCE]" "$MIGR" --help

    # report takes no arguments at all
    assert_exits_nonzero "$MIGR" report /tmp/somewhere

    # a missing explicit root rejects the whole invocation rather than silently
    # backing up less than was asked for
    assert_fails_with "could not resolve path" \
        "$MIGR" backup "$BACKUP_DIR" "$HOME/no_such_root"

    # overlapping roots are refused as a set, in dry-run exactly as live
    mkdir -p "$HOME/dir_a/nested"
    assert_fails_with "overlap" "$MIGR" backup "$BACKUP_DIR" "$HOME/dir_a" "$HOME/dir_a/nested"
    assert_fails_with "overlap" "$MIGR" backup "$BACKUP_DIR" "$HOME/dir_a" "$HOME/dir_a/nested" --dry-run

    # -h/--help must win over a scope-only flag that would otherwise be
    # rejected as "applies only to backup/report" -- the user asked for help,
    # not a scope validation error.
    assert_succeeds_with "Usage:" "$MIGR" backup --critical --help
    assert_succeeds_with "Usage:" "$MIGR" report --summary --help
    assert_succeeds_with "Usage:" "$MIGR" report --max-depth=2 --help
    assert_succeeds_with "Usage:" "$MIGR" restore --include-self --help
    assert_succeeds_with "Usage:" "$MIGR" restore --include-network-config --help
    assert_succeeds_with "Usage:" "$MIGR" restore --no-verify --help
    assert_succeeds_with "Usage:" "$MIGR" backup --no-verify --help
    assert_succeeds_with "Usage:" "$MIGR" help --critical
    # ...but a genuine conflict detected before --help is even parsed still refuses.
    assert_exits_nonzero "$MIGR" backup --critical --comprehensive --help

    # --version prints the version set in main.c, after any command too.
    local version
    version=$(sed -n 's/^#define MIGR_VERSION "\(.*\)"$/\1/p' ../src/main.c)
    if [ -z "$version" ]; then
        echo -e "  ${RED}✗${NC} MIGR_VERSION not found in ../src/main.c"
        exit 1
    fi
    assert_succeeds_with "migr $version" "$MIGR" --version
    assert_succeeds_with "migr $version" "$MIGR" backup --version
}

test_truncation() {
    echo -e "${BLUE}::${NC} Phase 10: path truncation safety"

    # A HOME so long that home/<anything> overflows PATH_MAX. It need not exist:
    # path_join fails on length alone, before any filesystem access.
    local longhome
    longhome="/$(head -c 4100 </dev/zero | tr '\0' h)"

    # Gap 1: xdg_resolve must refuse, not fall back to a relative "Documents" that
    # backup would then create in the current working directory. The message check
    # confirms a clean refusal rather than a crash on a NULL path. `env HOME=...`
    # sets the oversized HOME for this one command only, so it never leaks onward.
    assert_fails_with "HOME path too long" \
        env HOME="$longhome" "$MIGR" backup "$BACKUP_DIR" --critical

    # Same guard on restore. --dry-run skips the interactive confirm yet still
    # reaches xdg_resolve before touching anything.
    mkdir -p "$TEST_DIR/dummy_src"
    assert_fails_with "HOME path too long" \
        env HOME="$longhome" "$MIGR" restore "$TEST_DIR/dummy_src" --dry-run

    # Gap 3: report must not present a silent 0B estimate as success.
    assert_fails_with "HOME path too long" \
        env HOME="$longhome" "$MIGR" report

    # Gap 2: an unusable destination must be refused in dry-run exactly as it is
    # live, so the preview can never promise a backup that would fail. Payload
    # addresses are fd-anchored and short now (data/<root id>), so a deep target
    # no longer overflows per item — what still cannot work is a target path
    # that does not fit in PATH_MAX itself.
    local comp unusable
    comp=$(head -c 200 </dev/zero | tr '\0' c)
    unusable="$TEST_DIR/unusable"
    while [ ${#unusable} -lt 4200 ]; do unusable="$unusable/$comp"; done

    local dry live dry_out live_out
    set +e
    dry_out=$("$MIGR" backup "$unusable" --critical --dry-run 2>&1)
    dry=$?
    live_out=$("$MIGR" backup "$unusable" --critical 2>&1)
    live=$?
    set -e

    if [ "$dry" -eq "$live" ] && [ "$dry" -ne 0 ] && \
       [[ "$live_out" == *"Could not access"* ]] && [[ "$dry_out" == *"Could not access"* ]]; then
        echo -e "  ${GREEN}✓${NC} An unusable destination is refused identically in dry-run and live (exit $dry)."
    else
        echo -e "  ${RED}✗${NC} dry-run/live parity broken: dry=$dry live=$live"
        exit 1
    fi

    # A deep but valid target, by contrast, must now succeed: nothing in the
    # container layout concatenates a per-item destination path any more.
    local deep="$TEST_DIR/deep"
    while [ ${#deep} -lt 3800 ]; do deep="$deep/$comp"; done
    mkdir -p "$deep"
    local leaf src deep_out
    leaf=$(head -c 250 </dev/zero | tr '\0' x)
    src="$TEST_DIR/$leaf"
    echo hi > "$src"

    # A name this long leaves no room for a suffix, so its folder takes the id.
    deep_out=$("$MIGR" backup "$deep" "$src" 2>&1)
    if [[ "$deep_out" == *"Backup complete"* ]] && \
       [ "$(cat "$(sole_final_container "$deep")/data/EXPLICIT_0")" = "hi" ]; then
        echo -e "  ${GREEN}✓${NC} A deep-but-valid destination backs up without a PATH_MAX join."
    else
        echo -e "  ${RED}✗${NC} A deep-but-valid destination failed"
        echo "  output: $deep_out"
        exit 1
    fi

    # The fd-anchored restore core resolves destination_rel component by
    # component and never concatenates the full browser path. A deep but valid
    # HOME must therefore work in both preview and live restore. 4060 is
    # deliberately chosen, not just "big": long enough that HOME + the
    # deepest single destination path here (.config/google-chrome/Default/
    # Preferences, 41 bytes) would overflow PATH_MAX if ever naively
    # concatenated as one string (proving the fd-anchored walk doesn't do
    # that), but short enough that HOME + "/.config/user-dirs.dirs" (23
    # bytes) still fits -- xdg_resolve() now correctly refuses when that
    # join alone would overflow (P0 #24), so this fixture must stay under that
    # boundary (empirically confirmed at exactly 4073) to keep testing what it
    # was written to test, not that separate, already-correct refusal.
    local deep_home="$TEST_DIR/deep_home" room part_len
    mkdir "$deep_home"
    while [ ${#deep_home} -lt 4060 ]; do
        room=$((4060 - ${#deep_home} - 1))
        [ "$room" -le 0 ] && break
        part_len=100
        [ "$room" -lt "$part_len" ] && part_len=$room
        comp=$(head -c "$part_len" </dev/zero | tr '\0' h)
        deep_home="$deep_home/$comp"
        mkdir "$deep_home"
    done

    mkdir -p "$TEST_DIR/dummy_src/.config/google-chrome/Default"
    echo prefs > "$TEST_DIR/dummy_src/.config/google-chrome/Default/Preferences"
    local deep_home_out deep_home_rc deep_home_live_out deep_home_live_rc
    set +e
    deep_home_out=$(env HOME="$deep_home" "$MIGR" restore "$TEST_DIR/dummy_src" --dry-run 2>&1)
    deep_home_rc=$?
    deep_home_live_out=$(printf 'y\n' | env HOME="$deep_home" "$MIGR" restore "$TEST_DIR/dummy_src" 2>&1)
    deep_home_live_rc=$?
    set -e
    if [ "$deep_home_rc" -eq 0 ] &&
       [ "$deep_home_live_rc" -eq 0 ] &&
       [[ "$deep_home_out" == *"Dry run complete"* ]] &&
       [[ "$deep_home_live_out" == *"Restore complete"* ]] &&
       (cd "$deep_home" && grep -q '^prefs$' .config/google-chrome/Default/Preferences); then
        echo -e "  ${GREEN}✓${NC} A deep-but-real HOME previews and restores without a PATH_MAX join."
    else
        echo -e "  ${RED}✗${NC} Expected a deep HOME to preview and restore cleanly"
        echo "  dry exit=$deep_home_rc output: $deep_home_out"
        echo "  live exit=$deep_home_live_rc output: $deep_home_live_out"
        exit 1
    fi

    # If even one XDG fallback cannot be represented, legacy restore must stop
    # before restoring unrelated items. Continuing after a partial XDG
    # resolution would change the established legacy error boundary.
    local too_deep_home="$TEST_DIR/too_deep_home"
    mkdir "$too_deep_home"
    while [ ${#too_deep_home} -lt 4088 ]; do
        room=$((4088 - ${#too_deep_home} - 1))
        [ "$room" -le 0 ] && break
        part_len=100
        [ "$room" -lt "$part_len" ] && part_len=$room
        comp=$(head -c "$part_len" </dev/zero | tr '\0' z)
        too_deep_home="$too_deep_home/$comp"
        mkdir "$too_deep_home"
    done
    echo legacy-dotfile > "$TEST_DIR/dummy_src/.bashrc"

    local too_deep_out too_deep_rc
    set +e
    too_deep_out=$(env HOME="$too_deep_home" "$MIGR" restore "$TEST_DIR/dummy_src" --dry-run 2>&1)
    too_deep_rc=$?
    set -e
    if [ "$too_deep_rc" -ne 0 ] &&
       [[ "$too_deep_out" == *"HOME path too long"* ]] &&
       [[ "$too_deep_out" != *"Would restore: .bashrc"* ]]; then
        echo -e "  ${GREEN}✓${NC} Legacy restore stops when XDG destinations cannot all be resolved."
    else
        echo -e "  ${RED}✗${NC} Legacy XDG failure leaked into a partial restore"
        echo "  exit=$too_deep_rc output: $too_deep_out"
        exit 1
    fi

    # Target-HOME resolution now has a fixed PATH_MAX output contract. Even if
    # a lexically oversized HOME would canonicalize to a short path, it cannot
    # be represented by that resolver and must fail before backup creates a
    # container. This keeps the earlier no-partial-publication guarantee while
    # enforcing the user-context boundary at one entry point.
    local canon_base="$TEST_DIR/canon_home" canon_raw
    local canon_state="$canon_base/.local/state"
    local canon_cache="$canon_base/.cache"
    local canon_config="$canon_base/.config"
    mkdir -p "$canon_base/a" "$canon_state" "$canon_cache" "$canon_config" "$canon_base/Documents"
    echo canon > "$canon_base/Documents/note.txt"
    canon_raw="$canon_base"
    while [ ${#canon_raw} -lt 4200 ]; do
        canon_raw="$canon_raw/a/.."
    done

    local canon_backup="$TEST_DIR/canon_backup" canon_out canon_rc
    mkdir -p "$canon_backup"
    set +e
    canon_out=$(env HOME="$canon_raw" \
                    XDG_STATE_HOME="$canon_state" \
                    XDG_CACHE_HOME="$canon_cache" \
                    XDG_CONFIG_HOME="$canon_config" \
                    "$MIGR" backup "$canon_backup" --critical 2>&1)
    canon_rc=$?
    set -e

    if [ "$canon_rc" -ne 0 ] &&
       [[ "$canon_out" == *"HOME path too long"* ]] &&
       ! find "$canon_backup" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
        echo -e "  ${GREEN}✓${NC} A lexically oversized HOME is refused before backup creates a container."
    else
        echo -e "  ${RED}✗${NC} Expected oversized HOME to fail before container creation"
        echo "  exit=$canon_rc output: $canon_out"
        exit 1
    fi
}

test_restore_path_safety() {
    echo -e "${BLUE}::${NC} Phase 11: restore path safety"

    # A dangling final symlink is a filesystem object in the payload, not a
    # missing source. Preview must see it and live restore must recreate its
    # stored target string without following it.
    local dangling_src="$TEST_DIR/dangling_src"
    local dangling_home="$TEST_DIR/dangling_home"
    mkdir -p "$dangling_src" "$dangling_home"
    ln -s "missing-target" "$dangling_src/.bashrc"

    local dry_out dry_rc live_out live_rc
    set +e
    dry_out=$(env HOME="$dangling_home" "$MIGR" restore "$dangling_src" --dry-run 2>&1)
    dry_rc=$?
    live_out=$(printf 'y\n' | env HOME="$dangling_home" "$MIGR" restore "$dangling_src" 2>&1)
    live_rc=$?
    set -e
    if [ "$dry_rc" -eq 0 ] &&
       [ "$live_rc" -eq 0 ] &&
       [[ "$dry_out" == *"Would restore: .bashrc"* ]] &&
       [[ "$live_out" == *"Restore complete"* ]] &&
       [ -L "$dangling_home/.bashrc" ] &&
       [ "$(readlink "$dangling_home/.bashrc")" = "missing-target" ]; then
        echo -e "  ${GREEN}✓${NC} Dangling payload symlink is previewed and restored as a symlink."
    else
        echo -e "  ${RED}✗${NC} Dangling payload symlink handling diverged"
        echo "  dry exit=$dry_rc output: $dry_out"
        echo "  live exit=$live_rc output: $live_out"
        exit 1
    fi

    # An intermediate payload symlink must be refused by both modes. The file
    # behind it exists, so a path-following implementation would copy it.
    local unsafe_src="$TEST_DIR/unsafe_src"
    local unsafe_home="$TEST_DIR/unsafe_home"
    local outside_src="$TEST_DIR/outside_src"
    mkdir -p "$unsafe_src" "$unsafe_home" "$outside_src/google-chrome/Default"
    echo "outside-prefs" > "$outside_src/google-chrome/Default/Preferences"
    ln -s "$outside_src" "$unsafe_src/.config"

    set +e
    dry_out=$(env HOME="$unsafe_home" "$MIGR" restore "$unsafe_src" --dry-run 2>&1)
    dry_rc=$?
    live_out=$(printf 'y\n' | env HOME="$unsafe_home" "$MIGR" restore "$unsafe_src" 2>&1)
    live_rc=$?
    set -e
    if [ "$dry_rc" -ne 0 ] &&
       [ "$live_rc" -ne 0 ] &&
       [ ! -e "$unsafe_home/.config/google-chrome/Default/Preferences" ]; then
        echo -e "  ${GREEN}✓${NC} Dry-run and live restore both refuse an intermediate payload symlink."
    else
        echo -e "  ${RED}✗${NC} Intermediate payload symlink refusal diverged"
        echo "  dry exit=$dry_rc output: $dry_out"
        echo "  live exit=$live_rc output: $live_out"
        exit 1
    fi
}


test_v1_restore_dispatch() {
    echo -e "${BLUE}::${NC} Phase 12: versioned (v1) manifest restore dispatch"

    # A hand-crafted v1 manifest exercises CLI restore independently of the
    # backup writer. PAYLOAD/SOURCE/RESTORE need no percent-encoding here since
    # every byte used is in the encoder's safe set (see src/manifest.c's
    # grammar comment).
    local v1_src="$TEST_DIR/v1_src"
    local v1_home="$TEST_DIR/v1_home"
    mkdir -p "$v1_src/data/EXPLICIT_0" "$v1_src/data/EXPLICIT_1" "$v1_home"
    echo "project-note" > "$v1_src/data/EXPLICIT_0/note.txt"
    echo "external-note" > "$v1_src/data/EXPLICIT_1/external.txt"
    cat > "$v1_src/manifest.txt" <<'EOF'
MIGR_MANIFEST
VERSION=1
REPRESENTATION=native
SCOPE=explicit
SIDECAR_VERSION=0
ROOT_COUNT=2
ROOT ID=EXPLICIT_0 POLICY=HOME_RELATIVE PAYLOAD=EXPLICIT_0 SOURCE=Documents/project RESTORE=Documents/project
ROOT ID=EXPLICIT_1 POLICY=MANUAL_NATIVE PAYLOAD=EXPLICIT_1 SOURCE=/mnt/external/project
EOF

    local dry_out
    dry_out=$(env HOME="$v1_home" "$MIGR" restore "$v1_src" --dry-run 2>&1)
    assert_contains "$dry_out" "Files"
    assert_contains "$dry_out" "Would restore: ~/Documents/project"
    assert_contains "$dry_out" "Restore by hand"
    assert_contains "$dry_out" "/mnt/external/project"

    local live_out
    live_out=$(printf 'y\n' | env HOME="$v1_home" "$MIGR" restore "$v1_src" 2>&1)
    assert_contains "$live_out" "Restore complete"
    assert_file_exists "$v1_home/Documents/project/note.txt"
    if [ "$(cat "$v1_home/Documents/project/note.txt")" = "project-note" ]; then
        echo -e "  ${GREEN}✓${NC} HOME_RELATIVE root content matches the backup payload."
    else
        echo -e "  ${RED}✗${NC} HOME_RELATIVE root content does not match"
        exit 1
    fi
    if [ ! -e "$v1_home/EXPLICIT_1" ] && [ ! -e "$v1_home/external.txt" ] && [ ! -e "$v1_home/external-note" ]; then
        echo -e "  ${GREEN}✓${NC} MANUAL_NATIVE root was not auto-restored into home."
    else
        echo -e "  ${RED}✗${NC} MANUAL_NATIVE root was unexpectedly restored"
        exit 1
    fi
    assert_contains "$live_out" "/mnt/external/project"

    # A .partial-named source is refused before manifest dispatch
    # (docs/DECISIONS.md D15) -- an interrupted backup may be incomplete.
    local partial_src="$TEST_DIR/migr-eyildizemre.partial"
    mkdir -p "$partial_src"
    assert_fails_with "in-progress or abandoned" "$MIGR" restore "$partial_src" --dry-run

    # An unrecognized manifest version refuses the whole restore before ever
    # reaching the confirmation prompt -- no piped "y" is needed here.
    local unknown_src="$TEST_DIR/unknown_version_src"
    mkdir -p "$unknown_src"
    printf 'MIGR_MANIFEST\nVERSION=999\n' > "$unknown_src/manifest.txt"
    assert_fails_with "does not understand" env HOME="$v1_home" "$MIGR" restore "$unknown_src"

    # packages.txt is fd-anchored: a symlinked file must never be followed into
    # an arbitrary location.
    local pkg_src="$TEST_DIR/pkg_symlink_src"
    local pkg_home="$TEST_DIR/pkg_symlink_home"
    local pkg_outside="$TEST_DIR/pkg_outside_secret.txt"
    mkdir -p "$pkg_src" "$pkg_home"
    echo "outside-secret-content" > "$pkg_outside"
    ln -s "$pkg_outside" "$pkg_src/packages.txt"

    local pkg_live_out pkg_live_rc
    set +e
    pkg_live_out=$(printf 'y\n' | env HOME="$pkg_home" "$MIGR" restore "$pkg_src" 2>&1)
    pkg_live_rc=$?
    set -e
    if [ "$pkg_live_rc" -ne 0 ] &&
       [[ "$pkg_live_out" == *"packages.txt"* ]] &&
       [ "$(cat "$pkg_outside")" = "outside-secret-content" ]; then
        echo -e "  ${GREEN}✓${NC} A symlinked packages.txt is refused, its target left untouched."
    else
        echo -e "  ${RED}✗${NC} Symlinked packages.txt handling diverged"
        echo "  exit=$pkg_live_rc output: $pkg_live_out"
        exit 1
    fi

    # A sparse native payload larger than the destination's current free space
    # exercises the restore-side refusal without allocating the payload bytes.
    local space_src="$TEST_DIR/v1_restore_space_src"
    local space_home="$TEST_DIR/v1_restore_space_home"
    mkdir -p "$space_src/data/EXPLICIT_0" "$space_home"
    cat > "$space_src/manifest.txt" <<'EOF'
MIGR_MANIFEST
VERSION=1
REPRESENTATION=native
SCOPE=explicit
SIDECAR_VERSION=0
ROOT_COUNT=1
ROOT ID=EXPLICIT_0 POLICY=HOME_RELATIVE PAYLOAD=EXPLICIT_0 SOURCE=Documents/space RESTORE=Documents/space
EOF

    local space_available
    space_available=$(df -P -B1 "$space_home" | awk 'NR == 2 { print $4 }')
    if ! [[ "$space_available" =~ ^[0-9]+$ ]] ||
       [ "$space_available" -ge 9223372036854775806 ]; then
        echo -e "  ${RED}✗${NC} Could not derive a safe destination free-space test size."
        exit 1
    fi
    truncate -s "$((space_available + 1))" \
        "$space_src/data/EXPLICIT_0/space.bin"

    local space_dry_out space_dry_rc space_live_out space_live_rc
    set +e
    space_dry_out=$(env HOME="$space_home" "$MIGR" restore \
        "$space_src" --dry-run 2>&1)
    space_dry_rc=$?
    space_live_out=$(printf 'y\n' | env HOME="$space_home" "$MIGR" \
        restore "$space_src" 2>&1)
    space_live_rc=$?
    set -e
    if [ "$space_dry_rc" -eq 0 ] || [ "$space_live_rc" -eq 0 ] ||
       [ -e "$space_home/Documents/space" ]; then
        echo -e "  ${RED}✗${NC} Restore free-space refusal did not stop before mutation."
        echo "  dry exit=$space_dry_rc output: $space_dry_out"
        echo "  live exit=$space_live_rc output: $space_live_out"
        exit 1
    fi
    assert_contains "$space_dry_out" "Estimated restore size:"
    assert_contains "$space_dry_out" "Destination free space:"
    assert_contains "$space_dry_out" \
        "Error: not enough free space at $space_home (need "
    assert_not_contains "$space_dry_out" "Continue?"
    assert_contains "$space_live_out" "Estimated restore size:"
    assert_contains "$space_live_out" "Destination free space:"
    assert_contains "$space_live_out" \
        "Error: not enough free space at $space_home (need "
    assert_not_contains "$space_live_out" "Continue?"
    echo -e "  ${GREEN}✓${NC} Native restore refuses a sparse payload that exceeds destination space."
}

test_xdg_nested_destination_recovery() {
    echo -e "${BLUE}::${NC} Phase 12b: legacy XDG destination recovery"

    # user-dirs.dirs can legitimately map an XDG directory to a nested custom
    # path (a real xdg-user-dirs feature). On a fresh restore target, not just
    # the leaf but its parent too may not exist yet -- both a live restore
    # and a dry-run preview of it must recover the same way the native
    # restore engine's own resolve_parent(..., create_intermediates) already
    # does for every other restore root, not refuse.
    local xdg_src="$TEST_DIR/xdg_nested_src"
    local xdg_home="$TEST_DIR/xdg_nested_home"
    mkdir -p "$xdg_src/Documents" "$xdg_home/.config"
    echo nested-doc > "$xdg_src/Documents/note.txt"
    echo 'XDG_DOCUMENTS_DIR="$HOME/data/Documents"' > "$xdg_home/.config/user-dirs.dirs"

    if [ -e "$xdg_home/data" ]; then
        echo -e "  ${RED}✗${NC} fixture setup left \$HOME/data pre-existing"
        exit 1
    fi

    # A dry-run against the same fixture must preview the restore cleanly
    # (open_xdg_destination_anchor() walks up to the nearest existing
    # ancestor and hands the fd-anchored core a multi-component relative
    # path, exactly like every other restore root) -- not report a spurious
    # failure for a destination that a live restore would actually create --
    # while still never creating anything itself.
    local xdg_dry_out
    xdg_dry_out=$(env HOME="$xdg_home" "$MIGR" restore "$xdg_src" --dry-run 2>&1)
    assert_contains "$xdg_dry_out" "Would restore"
    if [ -e "$xdg_home/data" ]; then
        echo -e "  ${RED}✗${NC} Dry-run created \$HOME/data while resolving the XDG destination"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Dry-run previews the recovery without creating the missing XDG destination chain."
    fi

    local xdg_out
    xdg_out=$(printf 'y\n' | env HOME="$xdg_home" "$MIGR" restore "$xdg_src" 2>&1)
    assert_contains "$xdg_out" "Restore complete"
    assert_file_exists "$xdg_home/data/Documents/note.txt"
    if [ "$(cat "$xdg_home/data/Documents/note.txt")" = "nested-doc" ]; then
        echo -e "  ${GREEN}✓${NC} A custom XDG mapping whose parent doesn't exist yet is created and restored into."
    else
        echo -e "  ${RED}✗${NC} Nested XDG destination content does not match"
        exit 1
    fi
}

test_native_progress() {
    echo -e "${BLUE}::${NC} Phase 12a: native restore and verify progress"

    if ! command -v socat >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: 'socat' is not available for the TTY check."
        return
    fi

    local progress_src="$TEST_DIR/native_progress_src"
    local progress_home="$TEST_DIR/native_progress_home"
    local redirected_home="$TEST_DIR/native_progress_redirected_home"
    mkdir -p "$progress_src/Documents" "$progress_home" "$redirected_home"
    printf 'native progress\n' > "$progress_src/Documents/progress.txt"

    local pty_output pty_rc redirected_output
    set +e
    pty_output=$(printf 'y\n' | on_tty 80 env HOME="$progress_home" \
        "$MIGR" restore "$progress_src" 2>&1)
    pty_rc=$?
    set -e
    if [ "$pty_rc" -eq 0 ] && [[ "$pty_output" == *"Restored "*" in 00:"* ]] &&
       [[ "$pty_output" == *"current:"* ]] &&
       [[ "$pty_output" == *"/s"* ]] &&
       [ -f "$progress_home/Documents/progress.txt" ]; then
        echo -e "  ${GREEN}✓${NC} Native restore shows progress on a real TTY."
    else
        echo -e "  ${RED}✗${NC} Native restore did not produce TTY progress"
        echo "  exit=$pty_rc output: $pty_output"
        exit 1
    fi

    redirected_output=$(printf 'y\n' | env HOME="$redirected_home" \
        "$MIGR" restore "$progress_src" 2>&1)
    if [[ "$redirected_output" != *$'\rRestored '* ]] &&
       [ -f "$redirected_home/Documents/progress.txt" ]; then
        echo -e "  ${GREEN}✓${NC} Native restore suppresses progress when stdout is redirected."
    else
        echo -e "  ${RED}✗${NC} Redirected native restore unexpectedly emitted progress"
        echo "  output: $redirected_output"
        exit 1
    fi

    # A file changed in the second its backup is taken is not compared.
    local verify_dest="$TEST_DIR/native_progress_backup" verify_backup
    local verify_output verify_rc
    sleep 1
    env HOME="$progress_home" "$MIGR" backup "$verify_dest" \
        "$progress_home/Documents" >/dev/null 2>&1
    verify_backup=$(sole_final_container "$verify_dest")
    set +e
    verify_output=$(on_tty 40 env HOME="$progress_home" "$MIGR" verify \
        "$verify_backup" < /dev/null 2>&1)
    verify_rc=$?
    set -e
    # The whole line is longer than the terminal is wide.
    if [ "$verify_rc" -eq 0 ] &&
       [[ "$verify_output" == *$'\rVerifying backup: 1/1 items'* ]] &&
       [[ "$verify_output" == *"Backup verified"* ]] &&
       [ "$(widest_progress_line "$verify_output")" -eq 39 ]; then
        echo -e "  ${GREEN}✓${NC} Native verify shows progress cut to a narrow TTY."
    else
        echo -e "  ${RED}✗${NC} Native verify did not fit its progress to a narrow TTY"
        echo "  exit=$verify_rc output: $verify_output"
        exit 1
    fi

    # A versioned backup's restore counts what it checks first on the line.
    local versioned_home="$TEST_DIR/native_progress_versioned_home"
    local versioned_output versioned_rc
    mkdir -p "$versioned_home"
    set +e
    versioned_output=$(printf 'y\n' | on_tty 80 env HOME="$versioned_home" \
        "$MIGR" restore "$verify_backup" 2>&1)
    versioned_rc=$?
    set -e
    if [ "$versioned_rc" -eq 0 ] &&
       [[ "$versioned_output" == *"Checked the backup: "*" in 00:"* ]] &&
       [ -f "$versioned_home/Documents/progress.txt" ]; then
        echo -e "  ${GREEN}✓${NC} Versioned restore counts its check on a real TTY."
    else
        echo -e "  ${RED}✗${NC} Versioned restore did not count its check on a TTY"
        echo "  exit=$versioned_rc output: $versioned_output"
        exit 1
    fi
}


test_probe_refusal() {
    echo -e "${BLUE}::${NC} Phase 13: destination probe (backup preflight)"

    # A regular file is not a valid destination: reject it up front, in both live
    # and dry-run, before writing anything. This needs no special privilege.
    local file_dest="$TEST_DIR/not_a_dir"
    : > "$file_dest"
    assert_fails_with "is not a directory" "$MIGR" backup "$file_dest"
    assert_fails_with "is not a directory" "$MIGR" backup "$file_dest" --dry-run
    rm -f "$file_dest"

    # The remaining cases lean on directory mode bits, which root ignores.
    if [ "$(id -u)" = "0" ]; then
        echo -e "  ${GREEN}✓${NC} (mode-bit cases skipped as root: they do not restrict root)"
        return
    fi

    # A read-only destination that already exists: fsprobe cannot create its temp
    # subdirectory, so a live backup must refuse — and must not delete the dir it
    # did not create.
    local ro_dest="$TEST_DIR/readonly_dest"
    mkdir -p "$ro_dest"
    chmod 555 "$ro_dest"
    assert_fails_with "could not probe" "$MIGR" backup "$ro_dest"
    if [ ! -d "$ro_dest" ]; then
        echo -e "  ${RED}✗${NC} pre-existing read-only dest was removed on refusal"
        exit 1
    fi

    # Same read-only destination under --dry-run: the probe now runs for
    # real (I-6), so it must refuse identically to the live case above.
    assert_fails_with "could not probe" "$MIGR" backup "$ro_dest" --dry-run
    if compgen -G "$ro_dest/migr-*" > /dev/null; then
        echo -e "  ${RED}✗${NC} dry-run wrote a backup dir into a read-only dest"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} dry-run on read-only dest refuses exactly like a live run"
    chmod 755 "$ro_dest" # restore the write bit so teardown can remove it

    # A destination migr creates itself, then hits a probe refusal: the empty root
    # it made this run must be rolled back. umask 0222 makes mkdir() yield a 0555
    # root that fsprobe cannot write into; the umask stays inside the subshell.
    local new_dest="$TEST_DIR/new_probe_failure"
    local nd_out nd_rc
    set +e
    nd_out=$(umask 0222; "$MIGR" backup "$new_dest" 2>&1)
    nd_rc=$?
    set -e
    if [ "$nd_rc" -eq 0 ] || [[ "$nd_out" != *"could not probe"* ]]; then
        echo -e "  ${RED}✗${NC} expected probe refusal on self-created 0555 root; exit=$nd_rc"
        echo "  output: $nd_out"
        exit 1
    fi
    if [ -e "$new_dest" ]; then
        echo -e "  ${RED}✗${NC} migr-created root not rolled back after probe refusal"
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} migr-created root rolled back after probe refusal"
}


test_native_stale_reconciliation() {
    # An item that cannot be read is listed and the backup goes on (D109):
    # the backup keeps what it held for it, with everything below it, while
    # reconciliation still removes what left the source elsewhere.
    local sr_dest="$TEST_DIR/cp_stale_reconcile"
    local sr_keep="$TEST_DIR/cp_stale_reconcile_a_keep"
    local sr_broken="$TEST_DIR/cp_stale_reconcile_b_broken"
    mkdir -p "$sr_dest" "$sr_keep" "$sr_broken"
    echo will-be-deleted > "$sr_keep/gone.txt"
    echo stays-forever   > "$sr_keep/keeps.txt"
    echo locked > "$sr_broken/locked.txt"
    "$MIGR" backup "$sr_dest" "$sr_keep" "$sr_broken" >/dev/null 2>&1

    rm -f "$sr_keep/gone.txt"
    chmod 000 "$sr_broken"
    local sr_rc sr_out
    set +e
    sr_out=$("$MIGR" backup "$sr_dest" "$sr_keep" "$sr_broken" 2>&1)
    sr_rc=$?
    set -e
    chmod 755 "$sr_broken"
    local sr_final
    sr_final=$(sole_final_container "$sr_dest")
    assert_no_partial "$sr_dest"
    if [ "$sr_rc" -eq 1 ] && [[ "$sr_out" == *"cp_stale_reconcile_b_broken: open the folder"* ]] &&
       [ ! -e "$sr_final/data/cp_stale_reconcile_a_keep/gone.txt" ] &&
       [ "$(cat "$sr_final/data/cp_stale_reconcile_a_keep/keeps.txt")" = "stays-forever" ] &&
       [ "$(cat "$sr_final/data/cp_stale_reconcile_b_broken/locked.txt")" = "locked" ]; then
        echo -e "  ${GREEN}✓${NC} An unreadable root keeps its copy; a disappeared file elsewhere is removed."
    else
        echo -e "  ${RED}✗${NC} Stale reconciliation removed the wrong thing, or not the right one"
        echo "  exit=$sr_rc output: $sr_out"
        return 1
    fi

    # The same for a folder inside a root, beside a file that left the source.
    local sg_dest="$TEST_DIR/cp_stale_reconcile_gate"
    local sg_root="$TEST_DIR/cp_stale_reconcile_gate_root"
    mkdir -p "$sg_dest" "$sg_root/broken"
    echo will-be-deleted > "$sg_root/gone.txt"
    echo locked > "$sg_root/broken/locked.txt"
    "$MIGR" backup "$sg_dest" "$sg_root" >/dev/null 2>&1

    rm -f "$sg_root/gone.txt" "$sg_root/broken/locked.txt"
    chmod 000 "$sg_root/broken"
    local sg_rc
    set +e
    "$MIGR" backup "$sg_dest" "$sg_root" >/dev/null 2>&1
    sg_rc=$?
    set -e
    chmod 755 "$sg_root/broken"
    local sg_final
    sg_final=$(sole_final_container "$sg_dest")
    assert_no_partial "$sg_dest"
    if [ "$sg_rc" -eq 1 ] &&
       [ ! -e "$sg_final/data/cp_stale_reconcile_gate_root/gone.txt" ] &&
       [ "$(cat "$sg_final/data/cp_stale_reconcile_gate_root/broken/locked.txt")" = "locked" ]; then
        echo -e "  ${GREEN}✓${NC} An unreadable folder keeps what is below it; a disappeared sibling is removed."
    else
        echo -e "  ${RED}✗${NC} An unreadable folder lost what was below it, or a stale sibling stayed"
        return 1
    fi
}

test_container_production() {
    echo -e "${BLUE}::${NC} Phase 14: versioned container production wiring"

    if [ "$(id -u)" -eq 0 ]; then
        echo -e "  ${BLUE}i${NC} Native stale-reconciliation permission cases skipped (root bypasses 0000 permissions)."
    else
        test_native_stale_reconciliation
    fi

    # --- dry-run creates nothing at all, not even the destination root ---
    # `cp_dry` (the parent) exists; `never_created` (the actual destination)
    # does not -- the common first-time-use case (e.g. a subdirectory not yet
    # made on a fresh mount). The preview must still reflect the real
    # destination filesystem (falling back to the parent), not silently skip
    # size/space/capability checks just because the leaf isn't there yet.
    local dry_dest="$TEST_DIR/cp_dry/never_created"
    mkdir -p "$TEST_DIR/cp_dry"
    local dry_out
    dry_out=$("$MIGR" backup "$dry_dest" --critical --dry-run 2>&1)
    if [ -e "$dry_dest" ]; then
        echo -e "  ${RED}✗${NC} Dry run created the destination root"
        exit 1
    else
        echo -e "  ${GREEN}✓${NC} Dry run creates no target, container, data/ or control file."
        assert_contains "$dry_out" "Estimated backup size:"
        assert_contains "$dry_out" "Destination free space:"
        assert_contains "$dry_out" \
            "does not exist yet; the preview below reflects its parent directory's filesystem instead."
    fi

    # --- a second backup of the same install updates the first in place (D72) ---
    local twice="$TEST_DIR/cp_twice"
    mkdir -p "$twice"
    "$MIGR" backup "$twice" --critical >/dev/null 2>&1
    local twice_first twice_second_out twice_count
    twice_first=$(containers_matching "$twice" final)
    twice_second_out=$("$MIGR" backup "$twice" --critical 2>&1)
    twice_count=$(containers_matching "$twice" final | grep -c . || true)
    assert_no_partial "$twice"
    if [ "$twice_count" -eq 1 ] &&
       [ "$(containers_matching "$twice" final)" = "$twice_first" ] &&
       [[ "$twice_second_out" == *"Updating this install's backup in place."* ]] &&
       [[ "$twice_second_out" == *"Backup complete"* ]]; then
        echo -e "  ${GREEN}✓${NC} A second backup updated the first one in place."
    else
        echo -e "  ${RED}✗${NC} Expected the second backup to update the first, found $twice_count"
        echo "$twice_second_out"
        exit 1
    fi

    # A destination is a write location, so its final symlink must be followed
    # when the link resolves outside the selected source root.
    local link_src="$TEST_DIR/cp_fix_verify_src"
    local link_real="$TEST_DIR/cp_fix_verify_real"
    local link_path="$TEST_DIR/cp_fix_verify_link"
    mkdir -p "$link_src" "$link_real"
    echo symlink-target > "$link_src/file.txt"
    ln -s "$link_real" "$link_path"

    local link_out link_rc link_final_count link_final
    set +e
    link_out=$("$MIGR" backup "$link_path" "$link_src" 2>&1)
    link_rc=$?
    set -e
    link_final=$(containers_matching "$link_real" final)
    link_final_count=$(printf '%s' "$link_final" | grep -c . || true)
    if [ "$link_rc" -eq 0 ] && [ "$link_final_count" -eq 1 ] &&
       [ "$(cat "$link_real"/migr-*/data/cp_fix_verify_src/file.txt)" = "symlink-target" ] &&
       [[ "$link_out" == *"Backup complete"* ]]; then
        echo -e "  ${GREEN}✓${NC} A destination final symlink is followed for a valid backup."
    else
        echo -e "  ${RED}✗${NC} A valid destination final symlink was rejected"
        echo "  exit=$link_rc output: $link_out"
        exit 1
    fi

    # --- a failed write: keep a valid partial, then resume it ---
    # A file-size limit makes the copy of a large file fail with EFBIG, a
    # failure of the backup itself, unlike a source it cannot read (D109).
    # SIGXFSZ is ignored so that the write returns the error.
    local resume_dest="$TEST_DIR/cp_resume" resume_src="$HOME/resume_root"
    mkdir -p "$resume_dest" "$resume_src"
    echo readable > "$resume_src/good.txt"
    head -c 65536 /dev/zero > "$resume_src/large.bin"

    local first_out first_rc
    set +e
    first_out=$( (trap '' XFSZ; ulimit -f 16; "$MIGR" backup "$resume_dest" "$resume_src") 2>&1)
    first_rc=$?
    set -e

    local partial
    partial=$(containers_matching "$resume_dest" partial)
    if [ "$first_rc" -eq 2 ] &&
       [ -z "$(containers_matching "$resume_dest" final)" ] &&
       [ -n "$partial" ] &&
       [ -f "$partial/manifest.txt" ] &&
       [[ "$first_out" == *"kept for resume"* ]]; then
        echo -e "  ${GREEN}✓${NC} A failed capture publishes nothing and keeps a manifest-carrying partial."
    else
        echo -e "  ${RED}✗${NC} Failed backup did not leave a resumable partial"
        echo "  exit=$first_rc output: $first_out"
        exit 1
    fi

    # Two control-slot hazards planted in the partial at once: a symlink
    # (which must not be written through) and, on the next round, a plain
    # file (which must not survive into the published container). Restore
    # acts on whatever packages.txt it finds without re-deriving scope, so
    # an explicit backup that publishes one would drive package installs it
    # never recorded.
    local pkg_sentinel="$TEST_DIR/cp_pkg_sentinel"
    echo untouched > "$pkg_sentinel"
    ln -s "$pkg_sentinel" "$partial/packages.txt"

    local second_out
    second_out=$("$MIGR" backup "$resume_dest" "$resume_src" 2>&1)

    local resumed
    resumed=$(sole_final_container "$resume_dest")
    assert_no_partial "$resume_dest"
    assert_contains "$second_out" "Resuming an interrupted backup"
    if [ "$(cat "$resumed/data/resume_root/good.txt")" = "readable" ] &&
       [ "$(wc -c < "$resumed/data/resume_root/large.bin")" -eq 65536 ]; then
        echo -e "  ${GREEN}✓${NC} The rerun adopted that partial and finalized it with the full payload."
    else
        echo -e "  ${RED}✗${NC} Resumed container is missing payload"
        echo "  output: $second_out"
        exit 1
    fi

    if [ "$(cat "$pkg_sentinel")" = "untouched" ] && [ ! -e "$resumed/packages.txt" ]; then
        echo -e "  ${GREEN}✓${NC} A symlinked packages.txt was neither written through nor published."
    else
        echo -e "  ${RED}✗${NC} A symlinked packages.txt was written through or survived into the final container"
        exit 1
    fi

    # Same shape, but a perfectly ordinary file: an explicit backup exports
    # no package list, so a resumed container must not publish one.
    local stale_dest="$TEST_DIR/cp_stale"
    mkdir -p "$stale_dest"
    (trap '' XFSZ; ulimit -f 16; "$MIGR" backup "$stale_dest" "$resume_src") >/dev/null 2>&1 || true
    local stale_partial
    stale_partial=$(containers_matching "$stale_dest" partial)
    echo "malicious-package" > "$stale_partial/packages.txt"
    "$MIGR" backup "$stale_dest" "$resume_src" >/dev/null 2>&1

    local stale_final
    stale_final=$(sole_final_container "$stale_dest")
    if [ ! -e "$stale_final/packages.txt" ]; then
        echo -e "  ${GREEN}✓${NC} A stale packages.txt in an adopted partial is cleared, not published."
    else
        echo -e "  ${RED}✗${NC} An explicit backup published a package list it never exported:"
        cat "$stale_final/packages.txt"
        exit 1
    fi

    # A control slot that cannot be cleared at all must block publication
    # rather than be finalized around.
    local stuck_dest="$TEST_DIR/cp_stuck"
    mkdir -p "$stuck_dest"
    (trap '' XFSZ; ulimit -f 16; "$MIGR" backup "$stuck_dest" "$resume_src") >/dev/null 2>&1 || true
    local stuck_partial
    stuck_partial=$(containers_matching "$stuck_dest" partial)
    mkdir -p "$stuck_partial/packages.txt/stuck"

    local stuck_out stuck_rc
    set +e
    stuck_out=$("$MIGR" backup "$stuck_dest" "$resume_src" 2>&1)
    stuck_rc=$?
    set -e
    if [ "$stuck_rc" -ne 0 ] &&
       [ -z "$(containers_matching "$stuck_dest" final)" ] &&
       [[ "$stuck_out" == *"could not clear packages.txt"* ]]; then
        echo -e "  ${GREEN}✓${NC} An unclearable control slot blocks finalization instead of being published."
    else
        echo -e "  ${RED}✗${NC} An unclearable packages.txt did not block finalization"
        echo "  exit=$stuck_rc output: $stuck_out"
        exit 1
    fi

    # --- a destination inside a selected root is refused before anything runs ---
    local self_out self_rc
    set +e
    self_out=$("$MIGR" backup "$HOME/Documents/selfbackup" "$HOME/Documents" 2>&1)
    self_rc=$?
    set -e
    if [ "$self_rc" -ne 0 ] && [ ! -e "$HOME/Documents/selfbackup" ] &&
       [[ "$self_out" == *"destination is inside"* ]]; then
        echo -e "  ${GREEN}✓${NC} A destination inside a selected root is refused, creating nothing."
    else
        echo -e "  ${RED}✗${NC} A self-consuming destination was not refused"
        echo "  exit=$self_rc output: $self_out"
        exit 1
    fi

    set +e
    self_out=$("$MIGR" backup "$HOME/Documents/selfbackup" "$HOME/Documents" --dry-run 2>&1)
    self_rc=$?
    set -e
    if [ "$self_rc" -ne 0 ] && [ ! -e "$HOME/Documents/selfbackup" ]; then
        echo -e "  ${GREEN}✓${NC} Dry run refuses it identically, also creating nothing."
    else
        echo -e "  ${RED}✗${NC} Dry run did not refuse a self-consuming destination"
        exit 1
    fi

    # A built-in scope selects HOME's own subtrees, so a destination inside one
    # of them is the same hazard without any explicit path being named.
    assert_fails_with "destination is inside" \
        "$MIGR" backup "$HOME/Documents/inner_backup" --critical

    # A destination is a place to write into, so it must be followed through its
    # final symlink: a link living outside every root but pointing inside one
    # still writes inside one. (A root, by contrast, is copied as the object it
    # is and must not be dereferenced.)
    local alias_src="$HOME/alias_src" alias_link="$TEST_DIR/cp_target_link"
    mkdir -p "$alias_src/destination"
    echo payload > "$alias_src/file.txt"
    ln -s "$alias_src/destination" "$alias_link"

    local alias_out alias_rc
    set +e
    alias_out=$("$MIGR" backup "$alias_link" "$alias_src" 2>&1)
    alias_rc=$?
    set -e
    local alias_entries
    alias_entries=$(find "$alias_src" | wc -l)
    if [ "$alias_rc" -ne 0 ] && [ "$alias_entries" -eq 3 ] &&
       [[ "$alias_out" == *"destination is inside"* ]]; then
        echo -e "  ${GREEN}✓${NC} A destination symlink aliasing into a root is refused, writing nothing."
    else
        echo -e "  ${RED}✗${NC} A destination symlink aliased past the containment check"
        echo "  exit=$alias_rc entries=$alias_entries output: $alias_out"
        exit 1
    fi

    # The same symlink pointing somewhere legitimate must still be usable, or
    # the check above would just be banning symlinked destinations.
    local ok_link="$TEST_DIR/cp_ok_link"
    mkdir -p "$TEST_DIR/cp_ok_dest"
    ln -s "$TEST_DIR/cp_ok_dest" "$ok_link"
    assert_contains "$("$MIGR" backup "$ok_link" "$alias_src" 2>&1)" "Backup complete"

    # --- the packages.txt control slot is never opened in place ---
    # Both hazards below live in an adopted partial. Reusing whatever object is
    # already there would block the backup forever (a FIFO has no reader) or
    # destroy a file outside the container (a hardlink would be truncated and
    # overwritten with the package list).

    # The large file has to sit inside a root --critical actually
    # captures, or the first backup would simply succeed and leave no
    # partial to plant anything in. A file-size limit fails its copy, as
    # in the resume case above.
    mkdir -p "$HOME/Documents"
    local slot_large="$HOME/Documents/slot_large.bin"

    # Leaves a partial behind, with its packages.txt removed so the hazard
    # can be planted in an empty slot.
    make_partial_with_empty_slot() {
        local dest="$1" p
        rm -rf "$dest"; mkdir -p "$dest"
        head -c 65536 /dev/zero > "$slot_large"
        (trap '' XFSZ; ulimit -f 16; "$MIGR" backup "$dest" --critical) >/dev/null 2>&1 || true
        rm -f "$slot_large"
        p=$(containers_matching "$dest" partial)
        if [ -z "$p" ] || [ ! -d "$p" ]; then
            echo -e "  ${RED}✗${NC} fixture: no partial container to plant a control-slot hazard in" >&2
            exit 1
        fi
        rm -f "$p/packages.txt"
        printf '%s' "$p"
    }

    local fifo_dest="$TEST_DIR/cp_slot_fifo" fifo_partial fifo_rc
    fifo_partial=$(make_partial_with_empty_slot "$fifo_dest")
    mkfifo "$fifo_partial/packages.txt"
    set +e
    timeout 60 "$MIGR" backup "$fifo_dest" --critical >/dev/null 2>&1
    fifo_rc=$?
    set -e
    local fifo_final
    fifo_final=$(sole_final_container "$fifo_dest")
    if [ "$fifo_rc" -ne 124 ] && [ -f "$fifo_final/packages.txt" ] &&
       [ ! -p "$fifo_final/packages.txt" ]; then
        echo -e "  ${GREEN}✓${NC} A FIFO in the packages.txt slot neither blocks the backup nor survives it."
    else
        echo -e "  ${RED}✗${NC} A FIFO packages.txt blocked the backup or was published (exit=$fifo_rc)"
        exit 1
    fi

    local hl_dest="$TEST_DIR/cp_slot_hardlink" hl_partial
    local hl_sentinel="$TEST_DIR/cp_slot_sentinel"
    echo sentinel-original > "$hl_sentinel"
    hl_partial=$(make_partial_with_empty_slot "$hl_dest")
    ln "$hl_sentinel" "$hl_partial/packages.txt"
    "$MIGR" backup "$hl_dest" --critical >/dev/null 2>&1

    local hl_final
    hl_final=$(sole_final_container "$hl_dest")
    if [ "$(cat "$hl_sentinel")" = "sentinel-original" ] &&
       [ "$(stat -c '%h' "$hl_sentinel")" -eq 1 ] &&
       [ -s "$hl_final/packages.txt" ]; then
        echo -e "  ${GREEN}✓${NC} A hardlinked packages.txt is unlinked, not truncated: the outside file survives."
    else
        echo -e "  ${RED}✗${NC} A hardlinked packages.txt was written through to a file outside the container"
        echo "  sentinel: $(head -1 "$hl_sentinel")  links: $(stat -c '%h' "$hl_sentinel")"
        exit 1
    fi

    # --- an external root stays MANUAL_NATIVE: captured, reported, never restored ---
    local ext_dest="$TEST_DIR/cp_ext" ext_root="$TEST_DIR/outside_home"
    mkdir -p "$ext_dest" "$ext_root"
    echo external > "$ext_root/data.txt"
    "$MIGR" backup "$ext_dest" "$HOME/Documents" "$ext_root" >/dev/null 2>&1

    local ext_actual
    ext_actual=$(sole_final_container "$ext_dest")
    if grep -q "^ROOT ID=EXPLICIT_1 POLICY=MANUAL_NATIVE " "$ext_actual/manifest.txt" &&
       [ "$(cat "$ext_actual/data/outside_home/data.txt")" = "external" ]; then
        echo -e "  ${GREEN}✓${NC} An external root is captured under data/ as MANUAL_NATIVE."
    else
        echo -e "  ${RED}✗${NC} External root not captured as MANUAL_NATIVE"
        cat "$ext_actual/manifest.txt"
        exit 1
    fi

    local ext_home="$TEST_DIR/cp_ext_home" ext_restore_out
    mkdir -p "$ext_home"
    ext_restore_out=$(printf 'y\n' | env HOME="$ext_home" "$MIGR" restore "$ext_actual" 2>&1)
    assert_contains "$ext_restore_out" "Restore by hand"
    assert_contains "$ext_restore_out" "$ext_root"
    # the home-relative sibling root proves the restore itself ran
    if [ -f "$ext_home/Documents/note.txt" ] && [ ! -e "$ext_home/data.txt" ]; then
        echo -e "  ${GREEN}✓${NC} Restore recreates the home-relative root and leaves the external one alone."
    else
        echo -e "  ${RED}✗${NC} MANUAL_NATIVE root was auto-restored, or the home-relative root was not"
        echo "  output: $ext_restore_out"
        exit 1
    fi
}

test_portable_vfat_dispatch() {
    echo -e "${BLUE}::${NC} Phase 15: real-vfat portable dispatch smoke"

    if [ "$(id -u)" -ne 0 ]; then
        echo -e "  ${BLUE}↷${NC} skipped: root is required for loop and mount setup."
        return
    fi

    local tool
    for tool in losetup mkfs.vfat mount; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo -e "  ${BLUE}↷${NC} skipped: '$tool' is not available."
            return
        fi
    done

    local image="$TEST_DIR/portable-vfat.img"
    local mount_point="$TEST_DIR/portable-vfat"
    local loop loop_output mkfs_output mount_output
    local output actual_backup

    if ! dd if=/dev/zero of="$image" bs=1M count=64 >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: could not create the VFAT image."
        return
    fi

    if ! loop=$(losetup -f 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not find a free loop device."
        echo "$loop"
        return
    fi
    if ! loop_output=$(losetup "$loop" "$image" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not attach the VFAT image."
        echo "$loop_output"
        return
    fi
    PORTABLE_VFAT_LOOP="$loop"

    if ! mkfs_output=$(mkfs.vfat "$loop" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: VFAT formatting is unavailable."
        echo "$mkfs_output"
        return
    fi

    if ! mkdir -p "$mount_point"; then
        echo -e "  ${BLUE}↷${NC} skipped: could not create the casefold mountpoint."
        return
    fi
    if ! mount_output=$(mount -t vfat "$loop" "$mount_point" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: VFAT mounting is unavailable."
        echo "$mount_output"
        return
    fi
    PORTABLE_VFAT_MOUNT="$mount_point"

    rm -rf "$HOME"
    mkdir -p "$HOME/Documents"
    echo "vfat smoke" > "$HOME/Documents/note.txt"
    echo "second vfat file" > "$HOME/Documents/second.txt"

    local portable_dry portable_dry_verbose
    portable_dry=$("$MIGR" backup "$mount_point/dry-run-dest" --dry-run 2>&1)
    portable_dry_verbose=$("$MIGR" backup "$mount_point/dry-run-dest" --dry-run -v 2>&1)
    if [ "$portable_dry" = "$portable_dry_verbose" ]; then
        echo -e "  ${GREEN}✓${NC} Portable dry-run is unchanged by verbose."
    else
        echo -e "  ${RED}✗${NC} Portable dry-run changed under verbose."
        exit 1
    fi

    output=$("$MIGR" backup "$mount_point/dest" -v 2>&1)
    assert_contains "$output" "Backup complete"

    local capture_verbose_count
    capture_verbose_count=$(grep -F -c "  Capturing: $HOME/Documents -> data/Documents" <<<"$output" || true)
    if [ "$capture_verbose_count" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} Portable capture reports the root once, not once per file."
    else
        echo -e "  ${RED}✗${NC} Portable capture reported the root $capture_verbose_count time(s)."
        echo "$output"
        exit 1
    fi

    actual_backup=$(sole_final_container "$mount_point/dest")
    # A sidecar proves that the production CLI selected the portable path.
    assert_file_exists "$actual_backup/sidecar.migr"

    rm -f "$actual_backup/packages.txt"
    rm -rf "$HOME"
    mkdir -p "$HOME"
    # Declining the question restores nothing; a trailing slash names the
    # same backup.
    output=$(printf 'n\n' | "$MIGR" restore "$actual_backup/" 2>&1)
    assert_contains "$output" "Cancelled."
    if [ -e "$HOME/Documents" ]; then
        echo -e "  ${RED}✗${NC} A declined portable restore wrote into HOME."
        exit 1
    fi
    echo -e "  ${GREEN}✓${NC} A declined portable restore leaves HOME as it was."
    output=$(printf 'y\n' | "$MIGR" restore "$actual_backup" -v 2>&1)
    assert_contains "$output" "Restore complete"
    assert_not_contains "$output" $'\rRestored '
    local restore_verbose_count
    restore_verbose_count=$(grep -F -c "  Restoring: XDG_DOCUMENTS_DIR" <<<"$output" || true)
    if [ "$restore_verbose_count" -eq 1 ]; then
        echo -e "  ${GREEN}✓${NC} Portable restore reports the root once, not once per file."
    else
        echo -e "  ${RED}✗${NC} Portable restore reported the root $restore_verbose_count time(s)."
        echo "$output"
        exit 1
    fi
    assert_file_exists "$HOME/Documents/note.txt"
    if [ "$(cat "$HOME/Documents/note.txt")" = "vfat smoke" ]; then
        echo -e "  ${GREEN}✓${NC} Restored VFAT fixture content matches byte-for-byte."
    else
        echo -e "  ${RED}✗${NC} Restored VFAT fixture content does not match."
        exit 1
    fi

    # A journal with one record's kind damaged is rebuilt in place, and a
    # restore takes the backup again.
    local damaged="$TEST_DIR/portable-damaged" offset repair_output
    local repaired_home="$TEST_DIR/portable_repaired_home"
    cp -r "$actual_backup" "$damaged"
    mkdir -p "$repaired_home"
    offset=$(grep -obaP \
        'ENTRY\x00[^\x00]*\x00note\.txt\x00note\.txt\x00\x00\Kregular' \
        "$damaged/sidecar.migr" | cut -d: -f1)
    printf '#' | dd of="$damaged/sidecar.migr" bs=1 seek="${offset:?}" \
        conv=notrunc status=none
    assert_fails_with "'migr repair' on it rebuilds its journal" \
        env HOME="$repaired_home" "$MIGR" restore "$damaged" --dry-run
    repair_output=$("$MIGR" repair "$damaged" 2>&1)
    assert_contains "$repair_output" "Repaired the backup: $damaged"
    assert_contains "$repair_output" "  XDG_DOCUMENTS_DIR:note.txt"
    assert_succeeds_with "Backup verified" "$MIGR" verify "$damaged"
    assert_succeeds_with "Dry run complete" \
        env HOME="$repaired_home" "$MIGR" restore "$damaged" --dry-run

    # An update rebuilds a damaged journal first, and replaces a copy no
    # record names where it captures a new file. It runs on a copy of the
    # backup in a target of its own.
    local mended
    mkdir "$mount_point/mended"
    cp -r --preserve=timestamps "$actual_backup" "$mount_point/mended/"
    mended=$(sole_final_container "$mount_point/mended")
    offset=$(grep -obaP \
        'ENTRY\x00[^\x00]*\x00note\.txt\x00note\.txt\x00\x00\Kregular' \
        "$mended/sidecar.migr" | cut -d: -f1)
    printf '#' | dd of="$mended/sidecar.migr" bs=1 seek="${offset:?}" \
        conv=notrunc status=none
    echo "new file" > "$HOME/Documents/new.txt"
    echo "older copy" > "$mended/data/Documents/new.txt"
    output=$("$MIGR" backup "$mount_point/mended" 2>&1)
    rm "$HOME/Documents/new.txt"
    assert_contains "$output" "The backup journal is damaged"
    assert_contains "$output" "Backup complete"
    assert_succeeds_with "Backup verified" "$MIGR" verify "$mended"
    if [ "$(cat "$mended/data/Documents/new.txt")" = "new file" ]; then
        echo -e "  ${GREEN}✓${NC} The update replaced the copy no record named."
    else
        echo -e "  ${RED}✗${NC} The copy no record named was not replaced."
        exit 1
    fi

    if ! command -v socat >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: 'socat' is not available for the portable TTY check."
        return
    fi

    local portable_progress_home="$TEST_DIR/portable_progress_home"
    mkdir -p "$portable_progress_home"
    local portable_pty_output portable_pty_rc
    set +e
    portable_pty_output=$(printf 'y\n' | on_tty 80 \
        env HOME="$portable_progress_home" "$MIGR" restore "$actual_backup" -v \
        2>&1)
    portable_pty_rc=$?
    set -e
    if [ "$portable_pty_rc" -eq 0 ] &&
       [[ "$portable_pty_output" == *"Restored "*" in 00:"* ]] &&
       [[ "$portable_pty_output" == *"note.txt"* ]] &&
       [[ "$portable_pty_output" == *"/s"* ]] &&
       [ -f "$portable_progress_home/Documents/note.txt" ]; then
        echo -e "  ${GREEN}✓${NC} Portable restore shows progress on a real TTY."
    else
        echo -e "  ${RED}✗${NC} Portable restore did not produce TTY progress"
        echo "  exit=$portable_pty_rc output: $portable_pty_output"
        exit 1
    fi

    set +e
    portable_pty_output=$(on_tty 40 "$MIGR" verify "$actual_backup" \
        < /dev/null 2>&1)
    portable_pty_rc=$?
    set -e
    # The whole line is longer than the terminal is wide.
    if [ "$portable_pty_rc" -eq 0 ] &&
       [[ "$portable_pty_output" == *$'\rVerifying backup: '* ]] &&
       [[ "$portable_pty_output" == *"Backup verified"* ]] &&
       [ "$(widest_progress_line "$portable_pty_output")" -eq 39 ]; then
        echo -e "  ${GREEN}✓${NC} Portable verify shows progress cut to a narrow TTY."
    else
        echo -e "  ${RED}✗${NC} Portable verify did not fit its progress to a narrow TTY"
        echo "  exit=$portable_pty_rc output: $portable_pty_output"
        exit 1
    fi

}

test_casefold_name_equivalence() {
    echo -e "${BLUE}::${NC} Phase 16: per-directory casefold name-equivalence refusal"

    if [ "$(id -u)" -ne 0 ]; then
        echo -e "  ${BLUE}↷${NC} skipped: root is required for ext4 loop and mount setup."
        return
    fi

    local tool
    for tool in losetup mkfs.ext4 mount chattr; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo -e "  ${BLUE}↷${NC} skipped: '$tool' is not available."
            return
        fi
    done

    local image="$TEST_DIR/casefold.img"
    local mount_point="$TEST_DIR/casefold"
    local loop loop_output mkfs_output mount_output chattr_output
    if ! dd if=/dev/zero of="$image" bs=1M count=64 status=none; then
        echo -e "  ${BLUE}↷${NC} skipped: could not create the ext4 casefold image."
        return
    fi

    if ! loop=$(losetup -f 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not find a free loop device."
        echo "$loop"
        return
    fi
    if ! loop_output=$(losetup "$loop" "$image" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not attach the ext4 casefold image."
        echo "$loop_output"
        return
    fi
    CASEFOLD_LOOP="$loop"

    if ! mkfs_output=$(mkfs.ext4 -q -O casefold "$loop" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: ext4 casefold formatting is unavailable."
        echo "$mkfs_output"
        return
    fi

    mkdir -p "$mount_point"
    if ! mount_output=$(mount -t ext4 "$loop" "$mount_point" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: ext4 casefold mounting is unavailable."
        echo "$mount_output"
        return
    fi
    CASEFOLD_MOUNT="$mount_point"

    local source="$TEST_DIR/casefold_source"
    local casefold_home="$mount_point/casefold-home"
    local byte_home="$mount_point/byte-home"
    if ! mkdir -p "$source/data/CASEFOLD_TEST" "$casefold_home" "$byte_home"; then
        echo -e "  ${BLUE}↷${NC} skipped: could not create the casefold test directories."
        return
    fi
    if ! chattr_output=$(chattr +F "$casefold_home" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not enable the casefold flag on the test directory."
        echo "$chattr_output"
        return
    fi

    printf 'upper\n' > "$source/data/CASEFOLD_TEST/Documents"
    printf 'lower\n' > "$source/data/CASEFOLD_TEST/documents"
    cat > "$source/manifest.txt" <<'EOF'
MIGR_MANIFEST
VERSION=1
REPRESENTATION=native
SCOPE=explicit
SIDECAR_VERSION=0
ROOT_COUNT=1
ROOT ID=CASEFOLD_TEST POLICY=HOME_RELATIVE PAYLOAD=CASEFOLD_TEST SOURCE=casefold RESTORE=target
EOF

    local casefold_out casefold_rc
    set +e
    casefold_out=$(printf 'y\n' | env HOME="$casefold_home" \
        "$MIGR" restore "$source" 2>&1)
    casefold_rc=$?
    set -e
    if [ "$casefold_rc" -ne 0 ] &&
       [[ "$casefold_out" == *"CASEFOLD_TEST"* ]] &&
       [[ "$casefold_out" == *"Documents"* ]] &&
       [[ "$casefold_out" == *"documents"* ]] &&
       [[ "$casefold_out" == *"$casefold_home/target"* ]] &&
       [[ "$casefold_out" == *"casefold name lookup"* ]] &&
       [ ! -e "$casefold_home/target" ]; then
        echo -e "  ${GREEN}✓${NC} Casefold directory refuses ambiguous names before mutation."
    else
        echo -e "  ${RED}✗${NC} Casefold refusal did not name the roots, pair, destination, and reason"
        echo "  exit=$casefold_rc output: $casefold_out"
        exit 1
    fi

    local byte_out byte_rc
    set +e
    byte_out=$(printf 'y\n' | env HOME="$byte_home" \
        "$MIGR" restore "$source" 2>&1)
    byte_rc=$?
    set -e
    if [ "$byte_rc" -eq 0 ] &&
       [[ "$byte_out" == *"Restore complete"* ]] &&
       [ "$(cat "$byte_home/target/Documents")" = "upper" ] &&
       [ "$(cat "$byte_home/target/documents")" = "lower" ]; then
        echo -e "  ${GREEN}✓${NC} Non-casefold sibling on the same filesystem restores both names."
    else
        echo -e "  ${RED}✗${NC} Non-casefold sibling control did not restore normally"
        echo "  exit=$byte_rc output: $byte_out"
        exit 1
    fi

    # Names apart only in a letter outside ASCII are measured on the
    # destination; two roots the casefold folder takes for one are refused.
    local roots_home="$TEST_DIR/casefold_roots"
    local folded_target="$casefold_home/backup"
    mkdir -p "$roots_home/Ä" "$roots_home/ä"
    local folded_out folded_rc
    set +e
    folded_out=$(env HOME="$roots_home" "$MIGR" backup "$folded_target" \
        "$roots_home/Ä" "$roots_home/ä" 2>&1)
    folded_rc=$?
    set -e
    if [ "$folded_rc" -eq 2 ] &&
       [[ "$folded_out" == *"collides with"*"on this case-insensitive destination"* ]] &&
       [ -z "$(ls -A "$folded_target" 2>/dev/null)" ]; then
        echo -e "  ${GREEN}✓${NC} Casefold destination refuses two roots it takes for one."
    else
        echo -e "  ${RED}✗${NC} Casefold destination did not refuse the folded roots"
        echo "  exit=$folded_rc output: $folded_out"
        exit 1
    fi

    if ! umount "$mount_point" 2>/dev/null; then
        echo -e "  ${RED}✗${NC} Could not unmount the casefold test image."
        exit 1
    fi
    CASEFOLD_MOUNT=""
    if ! losetup -d "$loop" 2>/dev/null; then
        echo -e "  ${RED}✗${NC} Could not detach the casefold test loop device."
        exit 1
    fi
    CASEFOLD_LOOP=""
}

# A backup of a btrfs source reads a read-only snapshot (docs/DECISIONS.md
# D64): a file rewritten nonstop during the backup is captured once, cleanly;
# a nested subvolume keeps its content; no snapshot is left behind.
test_btrfs_snapshot_capture() {
    echo -e "${BLUE}::${NC} Phase 17: btrfs source snapshot"

    if [ "$(id -u)" -ne 0 ]; then
        echo -e "  ${BLUE}↷${NC} skipped: root is required for loop, mount, and snapshot setup."
        return
    fi
    local tool
    for tool in losetup mkfs.btrfs btrfs mount; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo -e "  ${BLUE}↷${NC} skipped: '$tool' is not available."
            return
        fi
    done

    local image="$TEST_DIR/btrfs.img"
    local mount_point="$TEST_DIR/btrfs"
    local loop output rc
    if ! truncate -s 256M "$image" 2>/dev/null ||
       ! loop=$(losetup -f --show "$image" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not attach a btrfs image."
        return
    fi
    BTRFS_LOOP="$loop"
    if ! mkfs.btrfs -q "$loop" >/dev/null 2>&1 ||
       ! mkdir -p "$mount_point" ||
       ! mount -t btrfs "$loop" "$mount_point" 2>/dev/null; then
        echo -e "  ${BLUE}↷${NC} skipped: btrfs formatting or mounting is unavailable."
        return
    fi
    BTRFS_MOUNT="$mount_point"

    btrfs subvolume create "$mount_point/home" >/dev/null
    local home="$mount_point/home/user"
    mkdir -p "$home/Documents"
    echo "steady" > "$home/Documents/steady.txt"
    btrfs subvolume create "$home/Documents/nested" >/dev/null
    echo "inside a nested subvolume" > "$home/Documents/nested/file.txt"
    echo "0" > "$home/Documents/busy.txt"

    ( while :; do date +%s%N > "$home/Documents/busy.txt"; done ) &
    BTRFS_WRITER=$!

    local dest="$TEST_DIR/btrfs-dest"
    set +e
    output=$(env HOME="$home" "$MIGR" backup "$dest" "$home/Documents" 2>&1)
    rc=$?
    set -e
    kill "$BTRFS_WRITER" 2>/dev/null || true
    wait "$BTRFS_WRITER" 2>/dev/null || true
    BTRFS_WRITER=""

    local container nested_copy leftovers
    container=$(containers_matching "$dest" final | head -n 1)
    nested_copy="$container/data/Documents/nested/file.txt"
    leftovers=$(find "$mount_point/home" -maxdepth 1 -name '.migr-snapshot-*' | wc -l)
    if [ "$rc" -eq 0 ] &&
       [[ "$output" == *"Backing up $mount_point/home from a read-only snapshot."* ]] &&
       [[ "$output" != *"changed while they were being backed up"* ]] &&
       [ -n "$container" ] &&
       [ "$(cat "$nested_copy" 2>/dev/null)" = "inside a nested subvolume" ] &&
       [ "$leftovers" -eq 0 ]; then
        echo -e "  ${GREEN}✓${NC} A btrfs source is backed up from one snapshot, nested subvolumes included, and the snapshot is removed."
    else
        echo -e "  ${RED}✗${NC} The btrfs snapshot backup did not behave as expected"
        echo "  exit=$rc leftovers=$leftovers container=$container output: $output"
        exit 1
    fi

    umount "$mount_point"
    BTRFS_MOUNT=""
    losetup -d "$loop"
    BTRFS_LOOP=""
}

# A changed file is staged before it replaces its copy (D110). On a
# destination with no room for both, it is written over its copy instead; a
# copy an interrupted update left in staging/ is removed before the
# free-space check, which would otherwise refuse the update. ext4 takes a
# native backup, vfat a portable one.
staging_on_a_full_destination() {
    local fstype="$1"
    if ! command -v "mkfs.$fstype" >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: 'mkfs.$fstype' is not available."
        return
    fi
    local image="$TEST_DIR/full-$fstype.img"
    local mount_point="$TEST_DIR/full-$fstype"
    local loop
    if ! truncate -s 64M "$image" 2>/dev/null ||
       ! loop=$(losetup -f --show "$image" 2>&1); then
        echo -e "  ${BLUE}↷${NC} skipped: could not attach a $fstype image."
        return
    fi
    FULL_LOOP="$loop"
    if ! "mkfs.$fstype" "$loop" >/dev/null 2>&1 ||
       ! mkdir -p "$mount_point" ||
       ! mount -t "$fstype" "$loop" "$mount_point" 2>/dev/null; then
        echo -e "  ${BLUE}↷${NC} skipped: $fstype formatting or mounting is unavailable."
        return
    fi
    FULL_MOUNT="$mount_point"

    local home="$TEST_DIR/full-home-$fstype"
    local dest="$mount_point/dest"
    local file="$home/Documents/big.bin"
    local free size output rc container copy
    rm -rf "$home"
    mkdir -p "$home/Documents"
    free=$(df --output=avail -B1 "$mount_point" | tail -n 1)
    size=$((free * 55 / 100 / 4096 * 4096))
    head -c "$size" /dev/urandom > "$file"
    output=$(env HOME="$home" "$MIGR" backup "$dest" "$home/Documents" 2>&1)
    assert_contains "$output" "Backup complete"
    container=$(sole_final_container "$dest")
    copy="$container/data/Documents/big.bin"

    head -c "$size" /dev/urandom > "$file"
    set +e
    output=$(env HOME="$home" "$MIGR" backup "$dest" "$home/Documents" -v 2>&1)
    rc=$?
    set -e
    if [ "$rc" -eq 0 ] &&
       [[ "$output" == *"No room to stage a new copy of $file; writing it over the old one."* ]] &&
       [[ "$output" == *"Backup complete"* ]] &&
       [ "$(sha256sum < "$copy")" = "$(sha256sum < "$file")" ] &&
       [ ! -e "$container/staging" ]; then
        echo -e "  ${GREEN}✓${NC} On a full $fstype destination, a changed file is written over its copy."
    else
        echo -e "  ${RED}✗${NC} The update of a changed file on a full $fstype destination did not behave as expected"
        echo "  exit=$rc output: $output"
        exit 1
    fi

    free=$(df --output=avail -B1 "$mount_point" | tail -n 1)
    mkdir "$container/staging"
    head -c $((free - 2 * 1048576)) /dev/zero > "$container/staging/copy"
    head -c $((free / 2 / 4096 * 4096)) /dev/urandom > "$home/Documents/new.bin"
    set +e
    output=$(env HOME="$home" "$MIGR" backup "$dest" "$home/Documents" 2>&1)
    rc=$?
    set -e
    if [ "$rc" -eq 0 ] && [[ "$output" == *"Backup complete"* ]] &&
       [ "$(sha256sum < "$container/data/Documents/new.bin")" = \
         "$(sha256sum < "$home/Documents/new.bin")" ] &&
       [ ! -e "$container/staging" ]; then
        echo -e "  ${GREEN}✓${NC} A copy left in staging/ on $fstype is removed before the free-space check."
    else
        echo -e "  ${RED}✗${NC} A copy left in staging/ on $fstype was not removed first"
        echo "  exit=$rc output: $output"
        exit 1
    fi

    umount "$mount_point"
    FULL_MOUNT=""
    losetup -d "$loop"
    FULL_LOOP=""
}

test_staging_on_a_full_destination() {
    echo -e "${BLUE}::${NC} Phase 18: staging on a full destination"
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "  ${BLUE}↷${NC} skipped: root is required for loop and mount setup."
        return
    fi
    if ! command -v losetup >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: 'losetup' is not available."
        return
    fi
    staging_on_a_full_destination ext4
    staging_on_a_full_destination vfat
}

test_install() {
    echo -e "${BLUE}::${NC} Phase 19: make install"
    local root="$TEST_DIR/install-root"
    local installed="$root/usr/bin/migr"
    make -C .. --no-print-directory install DESTDIR="$root" PREFIX=/usr >/dev/null
    assert_file_exists "$installed"
    if [ "$(stat -c %a "$installed")" = 755 ]; then
        echo -e "  ${GREEN}✓${NC} migr is installed with mode 755."
    else
        echo -e "  ${RED}✗${NC} migr is installed with mode $(stat -c %a "$installed")"
        exit 1
    fi
    assert_succeeds_with "migr " "$installed" --version
    local man_page="$root/usr/share/man/man1/migr.1"
    local completion="$root/usr/share/bash-completion/completions/migr"
    if [ -f "$man_page" ] && [ -f "$completion" ]; then
        echo -e "  ${GREEN}✓${NC} The man page and bash completion are installed."
    else
        echo -e "  ${RED}✗${NC} make install left out the man page or bash completion"
        exit 1
    fi
    make -C .. --no-print-directory uninstall DESTDIR="$root" PREFIX=/usr >/dev/null
    if [ ! -e "$installed" ] && [ ! -e "$man_page" ] && [ ! -e "$completion" ]; then
        echo -e "  ${GREEN}✓${NC} make uninstall removes them."
    else
        echo -e "  ${RED}✗${NC} make uninstall left a file under $root"
        exit 1
    fi
}

# The options and commands of --help, one per line.
cli_options() {
    grep -oE -- '(^|[][ ,"(|])--?[a-z][a-z-]*' | grep -oE -- '--?[a-z][a-z-]*' |
        sort -u
}

# The man page and the bash completion name the commands and options that
# --help does, and no others, so neither falls behind a change to migr's
# command line.
test_cli_docs() {
    echo -e "${BLUE}::${NC} Phase 20: the man page and bash completion match --help"
    local help man completion
    help=$("$MIGR" --help)
    man=$(sed 's/\\-/-/g' ../docs/migr.1)
    completion=$(grep -oz 'options="[^"]*"' ../completions/migr | tr '\0' '\n')

    local expected found name
    expected=$(cli_options <<<"$help")
    for name in "man page" completion; do
        if [ "$name" = "man page" ]; then
            found=$(cli_options <<<"$man")
        else
            found=$(sed 's/options=//' <<<"$completion" | cli_options)
        fi
        if [ "$found" = "$expected" ]; then
            echo -e "  ${GREEN}✓${NC} The $name names the options --help does."
        else
            echo -e "  ${RED}✗${NC} The $name and --help name other options:"
            diff <(echo "$expected") <(echo "$found") || true
            exit 1
        fi
    done

    expected=$(sed -n '/^Commands:/,/^$/p' <<<"$help" | awk 'NF { print $1 }' |
        grep -v '^Commands:$' | sort)
    local man_commands completion_commands
    man_commands=$(sed -n '/^\.SH COMMANDS/,/^\.SH OPTIONS/p' <<<"$man" |
        awk 'prev == ".TP" { gsub(/"/, "", $2); print $2 } { prev = $1 }' | sort)
    completion_commands=$(sed -n 's/^ *local commands="\(.*\)"$/\1/p' \
        ../completions/migr | tr ' ' '\n' | sort)
    if [ "$man_commands" = "$expected" ] && [ "$completion_commands" = "$expected" ]; then
        echo -e "  ${GREEN}✓${NC} Both name the commands --help does."
    else
        echo -e "  ${RED}✗${NC} The commands differ: --help, man page, completion:"
        echo "$expected" | tr '\n' ' '; echo
        echo "$man_commands" | tr '\n' ' '; echo
        echo "$completion_commands" | tr '\n' ' '; echo
        exit 1
    fi

    if ! command -v groff >/dev/null 2>&1; then
        echo -e "  ${BLUE}↷${NC} skipped: groff is not available to check the man page."
        return
    fi
    local warnings
    warnings=$(groff -man -ww -z ../docs/migr.1 2>&1)
    if [ -z "$warnings" ]; then
        echo -e "  ${GREEN}✓${NC} groff finds nothing to warn about in the man page."
    else
        echo -e "  ${RED}✗${NC} groff warns about the man page:"
        echo "$warnings"
        exit 1
    fi
}

# --- 4. RUN TESTS ---
echo -e "${BLUE}migr integration tests${NC}"
setup
test_report
test_dry_run
test_conf_public_wiring
test_backup
test_shell_history_consent
test_restore
test_packages
test_error_propagation
test_comprehensive
test_explicit_paths
test_errors
test_truncation
test_restore_path_safety
test_v1_restore_dispatch
test_xdg_nested_destination_recovery
test_native_progress
test_probe_refusal
test_container_production
test_portable_vfat_dispatch
test_casefold_name_equivalence
test_btrfs_snapshot_capture
test_staging_on_a_full_destination
test_install
test_cli_docs
echo -e "${GREEN}all tests passed${NC}"
