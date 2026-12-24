"""Update a ``ttk.Treeview`` in place instead of emptying and refilling it.

Refilling a table on every refresh costs one Tk call per row and throws away
the selected row and the scroll position. :func:`sync_rows` only touches rows
that appeared, disappeared or changed.

The row id must identify the *record* (a PID, an IP, an incident id), never its
position in the list. Position ids would leave the selection on "row 5" while
row 5 turns into a different record.
"""

from __future__ import annotations

from typing import Any, Iterable, Sequence, Tuple

Row = Tuple[str, Sequence[Any], Sequence[str]]


def sync_rows(tree: Any, rows: Iterable[Row]) -> int:
    """Make *tree* show exactly *rows*, in order, with the fewest changes.

    Args:
        tree: A flat ``ttk.Treeview``.
        rows: ``(iid, values, tags)`` tuples. A repeated ``iid`` is ignored
            after its first use.

    Returns:
        How many rows were inserted, updated or removed.
    """
    # Tk returns stored values as text, so compare against our own copy.
    shown = getattr(tree, "_sync_shown", None)
    if shown is None:
        shown = tree._sync_shown = {}
    present = set(tree.get_children())
    wanted: dict = {}
    for iid, values, tags in rows:
        wanted.setdefault(iid, (tuple(values), tuple(tags)))

    changed = 0
    gone = [iid for iid in present if iid not in wanted]
    if gone:
        tree.delete(*gone)
        changed += len(gone)

    for iid, row in wanted.items():
        if iid not in present:
            tree.insert("", "end", iid=iid, values=row[0], tags=row[1])
            changed += 1
        elif shown.get(iid) != row:
            tree.item(iid, values=row[0], tags=row[1])
            changed += 1

    tree._sync_shown = wanted
    order = tuple(wanted)
    if tuple(tree.get_children()) != order:
        tree.set_children("", *order)
    return changed


__all__ = ["sync_rows"]
