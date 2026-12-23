#!/usr/bin/env python3
"""Check that the C API covers the public API of the crates it exposes.

    api-coverage.py <api-coverage.txt> <sv2_ffi.h> <crate>.json ...

The .json files are rustdoc's (`cargo rustdoc -p <crate> -- -Z
unstable-options --output-format json`).  The public API of a crate is every
function, constant, static, type alias, trait, struct and enum a user of the
crate can name, every public inherent method and associated constant of
those structs and enums, and every method and associated constant of those
traits; an item that is re-exported is listed once, at its shortest path,
and an item of another crate that is re-exported is listed at the path it
is re-exported at.  Trait implementations and struct fields are not listed:
their type stands for them.  Neither are enum variants: the bindings match
the error enums of channels_sv2 without a wildcard arm, so a new variant of
one does not compile until it has a status.
A type in a private module that no path names is not seen.

Each line of api-coverage.txt is one of

    <item> = <C name>[, <C name>...]    the item is reached through these
    <pattern> = ! <n> <reason>          the <n> items the pattern matches
                                        (`*` is any run of characters) are
                                        left out of the C API, and why

Only a line that leaves items out is a pattern, and it says how many items
it matches, so that a new item of a crate is never taken in unseen; any
other line names one item, letter for letter.  The
check fails when an item has no line or more than one, when a C name is not
in the header, when a line matches no item, and when a pattern matches
another number of items than it says.  With `--list` it prints the items and
does not check.
"""
import fnmatch
import json
import re
import sys


def kind(item):
    return next(iter(item["inner"]))


def walk(doc, module_id, path, out, seen):
    index = doc["index"]
    for child in index[str(module_id)]["inner"]["module"]["items"]:
        item = index.get(str(child))
        if item is None or item["visibility"] != "public":
            continue
        k = kind(item)
        if k == "use":
            use = item["inner"]["use"]
            target = index.get(str(use["id"])) if use["id"] is not None else None
            if target is None:
                # a re-export of another crate's item
                if not use["is_glob"]:
                    out.setdefault((f"{path}::{use['name']}", None), []).append(f"{path}::{use['name']}")
                continue
            if use["is_glob"]:
                if kind(target) == "module" and (use["id"], path) not in seen:
                    seen.add((use["id"], path))
                    walk(doc, use["id"], path, out, seen)
                continue
            item, k, name = target, kind(target), use["name"]
        else:
            name = item["name"]
        here = f"{path}::{name}"
        if k == "module":
            if (item["id"], here) not in seen:
                seen.add((item["id"], here))
                walk(doc, item["id"], here, out, seen)
        elif k in ("function", "constant", "static", "type_alias"):
            out.setdefault((item["id"], None), []).append(here)
        elif k == "trait":
            out.setdefault((item["id"], None), []).append(here)
            for member_id in item["inner"]["trait"]["items"]:
                member = index[str(member_id)]
                if kind(member) in ("function", "assoc_const"):
                    out.setdefault((item["id"], member["name"]), []).append(f"{here}::{member['name']}")
        elif k in ("struct", "enum", "union"):
            out.setdefault((item["id"], None), []).append(here)
            for impl_id in item["inner"][k]["impls"]:
                impl = index[str(impl_id)]["inner"]["impl"]
                if impl["trait"] is not None:
                    continue
                for member_id in impl["items"]:
                    member = index[str(member_id)]
                    if member["visibility"] == "public" and kind(member) in ("function", "assoc_const"):
                        out.setdefault((item["id"], member["name"]), []).append(f"{here}::{member['name']}")


def public_api(files):
    items = set()
    for file in files:
        doc = json.load(open(file))
        out = {}
        walk(doc, doc["root"], doc["index"][str(doc["root"])]["name"], out, set())
        # a re-exported item once, at its shortest path
        items.update(min(paths, key=lambda p: (p.count("::"), p)) for paths in out.values())
    return sorted(items)


def main():
    args = sys.argv[1:]
    listing = "--list" in args
    args = [a for a in args if a != "--list"]
    if listing:
        print("\n".join(public_api(args)))
        return 0
    coverage, header, files = args[0], open(args[1]).read(), args[2:]
    items = public_api(files)
    header = re.sub(r"/\*.*?\*/|//[^\n]*", "", header, flags=re.S)
    c_names = set(re.findall(r"\b(?:sv2_ffi_\w+|SV2_FFI_\w+|Sv2Ffi\w+)\b", header)) - {"SV2_FFI_H"}
    lines, failures = {}, []
    for number, line in enumerate(open(coverage), 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        where = f"api-coverage.txt:{number}"
        pattern, _, value = (part.strip() for part in line.partition("="))
        leaves_out = value.startswith("!")
        # a line that leaves items out is a pattern; any other names one item
        matched = [i for i in items if (fnmatch.fnmatchcase(i, pattern) if leaves_out else i == pattern)]
        if not matched:
            failures.append(f"{where}: `{pattern}` matches nothing in the crates")
        if leaves_out:
            count, _, reason = value[1:].strip().partition(" ")
            if not count.isdigit() or not reason.strip():
                failures.append(f"{where}: `{pattern}` is left out without `! <n> <reason>`")
            elif int(count) != len(matched):
                failures.append(f"{where}: `{pattern}` matches {len(matched)} items, not {count}: " + ", ".join(matched))
        else:
            for name in (n.strip() for n in value.split(",")):
                if name not in c_names:
                    failures.append(f"{where}: `{name}` is not in the header")
        for item in matched:
            lines.setdefault(item, []).append(str(number))
    failures += [f"not covered: {i}" for i in items if i not in lines]
    failures += [f"{i} has more than one line: {', '.join(n)}" for i, n in lines.items() if len(n) > 1]
    print("\n".join(failures))
    print(f"{len(items)} public items, {len(lines)} covered", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
