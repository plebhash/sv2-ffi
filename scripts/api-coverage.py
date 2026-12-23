#!/usr/bin/env python3
"""Check that the C API covers the public API of the crates it wraps.

    api-coverage.py <api-coverage.txt> <sv2_ffi.h> <crate>.json ...

The .json files are rustdoc's (`cargo rustdoc -p <crate> -- -Z
unstable-options --output-format json`).  The public API of a crate is every
function, constant, static, type alias, trait, struct and enum a user of the
crate can name, and every public inherent method and associated constant of
those structs and enums; an item that is re-exported is listed once, at its
shortest path.  Trait implementations, enum variants and struct fields are
not listed: their type stands for them.

Each line of api-coverage.txt is one of

    <item> = <C name>[, <C name>...]    the item is reached through these
    <pattern> = ! <reason>              the items the pattern matches (`*`
                                        is any run of characters) are left
                                        out of the C API, and why

The check fails when an item has no line, when a C name is not in the
header, or when a line matches no item.  With `--list` it prints the items
and does not check.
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
                continue  # a re-export of another crate's item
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
        elif k in ("function", "constant", "static", "type_alias", "trait"):
            out.setdefault((item["id"], None), []).append(here)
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
    c_names = set(re.findall(r"\b(?:sv2_ffi_\w+|SV2_FFI_\w+|Sv2Ffi\w+)\b", header))
    covered, failures = set(), []
    for number, line in enumerate(open(coverage), 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        pattern, _, value = (part.strip() for part in line.partition("="))
        matched = [i for i in items if fnmatch.fnmatchcase(i, pattern)]
        if not matched:
            failures.append(f"api-coverage.txt:{number}: `{pattern}` matches nothing in the crates")
        if value.startswith("!"):
            if not value[1:].strip():
                failures.append(f"api-coverage.txt:{number}: `{pattern}` is left out without a reason")
        else:
            for name in (n.strip() for n in value.split(",")):
                if name not in c_names:
                    failures.append(f"api-coverage.txt:{number}: `{name}` is not in the header")
        covered.update(matched)
    failures += [f"not covered: {i}" for i in items if i not in covered]
    print("\n".join(failures))
    print(f"{len(items)} public items, {len(items) - len([i for i in items if i not in covered])} covered", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
