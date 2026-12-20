#!/usr/bin/env bash
# Collects the licence texts of what a binary of this crate is built from, for its image
# (TASK-550): the crates of `cargo tree`, from their sources in cargo's registry, and the Rust
# standard library. Run from rust/ after the build, with the arguments of that build:
#
#   ti-hsm-sidecar/licenses.sh <directory> <cargo tree arguments>…
#
# A crate without a licence text in its package stops the build, so that no image is published
# without one, unless it is named below with the crate of its own repository that has the text.
set -euo pipefail
out=$1
shift
here=$(cd "$(dirname "$0")" && pwd)
registry=${CARGO_HOME:-$HOME/.cargo}/registry/src
mkdir -p "$out/crates"
missing=0

# The licence files of a crate's package, also those of code it vendors.
texts() {
    (cd "$registry"/*/"$1" && find . -type f \( -iname 'licen[sc]e*' -o -iname 'copying*' \
        -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'unlicense*' -o -ipath '*/licenses/*' \) ! -name '*.rs')
}

while IFS='|' read -r package licence; do
    read -r name version _ <<<"$package"
    version=${version#v}
    if [ "$name" = ti-hsm-sidecar ]; then
        cp "$here/LICENSE" "$out/LICENSE"
        continue
    fi
    source=$name-$version
    # One repository and one version with tonic, whose package has the text.
    [ "$name" != tonic-prost ] || source=tonic-$version
    files=$(texts "$source")
    if [ -z "$files" ]; then
        echo "$name $version ($licence): no licence text in the package" >&2
        missing=1
        continue
    fi
    while read -r file; do
        mkdir -p "$out/crates/$name-$version/$(dirname "$file")"
        cp "$(echo "$registry"/*/"$source")/$file" "$out/crates/$name-$version/$file"
    done <<<"$files"
    echo "$name $version $licence" >>"$out/crates.txt"
done < <(cargo tree --locked -p ti-hsm-sidecar -e normal --prefix none --format '{p}|{l}' "$@" | sed 's/ (\*)$//' | sort -u)
[ "$missing" = 0 ] || exit 1
# The standard library's, musl's included, which a static binary holds.
rust=$(rustc --print sysroot)/share/doc/rust
mkdir "$out/rust"
cp "$rust/COPYRIGHT-library.html" "$out/rust/"
cp -R "$rust/licenses" "$out/rust/"
