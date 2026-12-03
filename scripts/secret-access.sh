#!/usr/bin/env bash
#
# The functions of the node source that read the bytes of a secret are a closed list.
#
#   scripts/secret-access.sh           prints the list, as the source has it
#   scripts/secret-access.sh --check   compares it with egress/secret-access.tsv and fails when
#                                      they differ
#
# The list is every function of the node source that names `expose_secret`. The bytes of a
# secret are read through `Secret::expose_secret` and through nothing else: the field of
# `Secret` and the three private keys of `NodeKeys` are private to protocol/src/secret.rs. For
# that file the list holds the functions that touch those private fields. So the list is every
# place of the node program that can read a secret, and a reader sees all of them in
# egress/secret-access.tsv.
#
# The node source is protocol/src and enclave/src without the code that is compiled for tests
# only and without the generator of the test vectors (protocol/src/bin/), which is a separate
# program. The code for tests only is enclave/src/tests/, enclave/src/testing.rs,
# protocol/src/testing.rs, and in every file its test module: the lines from a `#[cfg(test)]`
# at the start of a line that is followed by `mod tests {` or `pub mod tests {`. A test module
# that lies in a file of its own (`#[cfg(test)]` followed by `mod tests;`) does not end the
# reading of the file that declares it. A file is read up to its test module, so the test
# module is the last item of a file: the script fails when a line that is neither empty nor a
# comment follows it. A comment line names no function and is no use.
#
# `--check` also counts, apart from the reading that makes the list, how often the node source
# names `expose_secret`, and fails when the count is not the sum of the list.
#
# egress/secret-access.tsv holds one line per function, with five columns separated by tabs:
# file, function, uses, use, note. The first three are what this script prints. `use` says by
# which of the cases a secret leaves a node the function sends what it read, that it computes
# with it inside the node, or that a value that is no secret leaves in the clear. `note` says
# what the function does with what it read.
#
#   record      a credential record: the ciphertext of a credential under the user key, which
#               goes to the operator domain
#   peer-node   a delegation with the one-time values and the log sealer that belong to it,
#               sealed to a node that passed the verification
#   provider    a request that carries an OAuth token, to an address the provider definitions
#               name for that provider
#   mail        a mail connection that uses a mail app password, to the address of that mail
#               service in the node source
#   caller      a vault value that is typed into a web page, or a code computed from a TOTP
#               seed, sealed to the process of the operator domain that made the call
#   send-node   a vault value an HTTP request carries, sealed to a verified node that holds no
#               user key
#   bound-host  the request with that value, which a node without user keys sends to the host
#               the value is bound to
#   log-store   the credentials of the log store, which the host program gave the node: they
#               sign a request to the log store or go to it inside that request. They are
#               values of the operator, not a secret of an account
#   in-node     the bytes are used inside the node: the result is a secret again, a public key,
#               a signature or a message authentication code, a ciphertext, a length, or the
#               outcome of a check
#   declassify  a value that depends on what was read leaves the node in the clear and is no
#               secret: a part of an opened envelope or of a plaintext that is not the
#               credential, a value a protocol publishes, or the outcome of a check that the
#               answer of a call states. The note names the value

set -euo pipefail

cd "$(dirname "$0")/.."

ACCESS_LIST="egress/secret-access.tsv"

# The accessor of a secret.
ACCESSOR="expose_secret"

# The uses a line of the list can state.
USES="record peer-node provider mail caller send-node bound-host log-store in-node declassify"

# The line that defines the accessor: `fn expose_secret(`. A definition is not a use.
DEFINITION="fn $ACCESSOR[(<]"

# Writes a failure to the standard error.
fail() {
    echo "secret-access: $*" >&2
}

node_sources() {
    find protocol/src enclave/src -name '*.rs' \
        -not -path 'protocol/src/bin/*' \
        -not -path 'protocol/src/testing.rs' \
        -not -path 'enclave/src/tests/*' \
        -not -path 'enclave/src/testing.rs' \
        | LC_ALL=C sort
}

# Prints `file<TAB>function<TAB>count` for every function of the file `$1` whose body matches
# the pattern `$2`, up to the test module of the file. A method is named `Type::function`.
functions_matching() {
    awk -v file="$1" -v pattern="$2" -v definition="$DEFINITION" '
        # The test module of a file: everything from here on is test code. The declaration
        # of a test module that lies in another file (`mod tests;`) is not the end.
        /^#\[cfg\(test\)\]$/ { pending = 1; next }
        pending && /^(pub )?mod tests [{]$/ { exit }
        { pending = 0 }
        # A comment names no function and is no use.
        /^[ ]*\/\// { next }
        # rustfmt puts every top-level item at column 0 and every method one level in.
        /^impl/ {
            type = $0
            sub(/^impl(<[^>]*>)? /, "", type)
            if (type ~ / for /) sub(/^.* for /, "", type)
            sub(/[^A-Za-z0-9_].*$/, "", type)
        }
        /^}/ { type = "" }
        match($0, /fn [a-z_0-9]+/) {
            name = substr($0, RSTART + 3, RLENGTH - 3)
            if (type != "" && $0 ~ /^ /) name = type "::" name
        }
        # The definition of the accessor is not a use.
        $0 ~ definition { next }
        {
            line = $0
            uses = gsub(pattern, "", line)
            if (uses > 0) {
                if (!(name in count)) names[++n] = name
                count[name] += uses
            }
        }
        END {
            for (i = 1; i <= n; i++) printf "%s\t%s\t%d\n", file, names[i], count[names[i]]
        }
    ' "$1"
}

# The functions that name the accessor.
secret_uses() {
    node_sources | while read -r file; do
        functions_matching "$file" "$ACCESSOR"
    done
}

# The functions of the secret module itself that touch the private fields: the field of
# `Secret` and the three private keys of `NodeKeys`.
secret_fields() {
    functions_matching protocol/src/secret.rs \
        '(self|secret)[.]0|self[.](sign|seal|seal_hybrid)[^(_a-z]'
}

# Prints `file:line` for every line after the test module of the file `$1` that is neither
# empty nor a comment. `functions_matching` does not read these lines.
code_after_tests() {
    awk -v file="$1" '
        closed && !/^[ ]*$/ && !/^[ ]*\/\// { printf "%s:%d\n", file, NR }
        inside && $0 == "}" { inside = 0; closed = 1 }
        pending && /^(pub )?mod tests [{]$/ { inside = 1 }
        { pending = ($0 == "#[cfg(test)]") }
    ' "$1"
}

# Fails when a file of the node source has code after its test module.
tests_are_last() {
    local misplaced
    misplaced=$(node_sources | while read -r file; do code_after_tests "$file"; done)
    if [ -n "$misplaced" ]; then
        fail "code follows the test module of a file, where this script does not read it"
        printf '%s\n' "$misplaced" >&2
        return 1
    fi
}

# Prints the lines of the file `$1` outside its test module, without the comment lines. The
# count of `--check` is made on these lines, apart from the reading of `functions_matching`.
node_lines() {
    awk '
        inside { if ($0 == "}") inside = 0; next }
        held != "" {
            if ($0 ~ /^(pub )?mod tests [{]$/) { held = ""; inside = 1; next }
            print held
            held = ""
        }
        $0 == "#[cfg(test)]" { held = $0; next }
        /^[ ]*\/\// { next }
        { print }
        END { if (held != "") print held }
    ' "$1"
}

# How often the node source names the accessor, outside its definition.
count_in_source() {
    node_sources | while read -r file; do
        node_lines "$file"
    done | { grep -E -v "$DEFINITION" || true; } | { grep -E -o "$ACCESSOR" || true; } \
        | wc -l | tr -d ' '
}

# The lines of the list that are neither a comment nor empty.
listed_lines() {
    grep -v '^#' "$ACCESS_LIST" | grep -v '^$' || true
}

# Compares the three columns of the list that this script computes with the source, and checks
# the form of every line of the list.
compare() {
    local found="$1" listed failed=0
    if [ ! -f "$ACCESS_LIST" ]; then
        fail "$ACCESS_LIST is missing"
        return 1
    fi
    listed=$(listed_lines | cut -f 1-3)
    if [ "$listed" != "$found" ]; then
        fail "the functions that read a secret differ from $ACCESS_LIST"
        diff <(printf '%s\n' "$listed") <(printf '%s\n' "$found") >&2 || true
        fail "'<' is listed, '>' is in the source"
        failed=1
    fi
    if listed_lines | awk -F '\t' 'NF != 5 || $5 == "" { bad = 1 } END { exit !bad }'; then
        fail "a line of $ACCESS_LIST lacks one of its five columns"
        failed=1
    fi
    local use
    for use in $(listed_lines | cut -f 4 | LC_ALL=C sort -u); do
        case " $USES " in
            *" $use "*) ;;
            *)
                fail "unknown use '$use' in $ACCESS_LIST"
                failed=1
                ;;
        esac
    done
    return "$failed"
}

# Fails when the count made on the lines of the node source is not the sum of the list.
cross_check() {
    local counted listed
    counted=$(count_in_source)
    listed=$(printf '%s\n' "$1" | awk -F '\t' '{ sum += $3 } END { print sum + 0 }')
    if [ "$counted" != "$listed" ]; then
        fail "the node source names $ACCESSOR $counted times," \
            "and the functions of the list account for $listed"
        return 1
    fi
}

case "${1:-}" in
    "")
        tests_are_last
        secret_uses
        secret_fields
        ;;
    --check)
        failed=0
        tests_are_last || failed=1
        uses=$(secret_uses)
        access=$(printf '%s\n%s' "$uses" "$(secret_fields)")
        compare "$access" || failed=1
        cross_check "$uses" || failed=1
        if [ "$failed" -ne 0 ]; then
            exit 1
        fi
        readers=$(printf '%s\n' "$access" | wc -l | tr -d ' ')
        echo "secret-access: $readers functions read a secret, all listed"
        ;;
    *)
        echo "usage: scripts/secret-access.sh [--check]" >&2
        exit 2
        ;;
esac
