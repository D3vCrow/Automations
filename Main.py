"""
Main.py: Premium Toolbox GUI Application
Refactored for Grid Layout, Search, and Smart Icons.

Tools are launched as isolated subprocesses via ``tools._runner`` so a
crashing tool cannot bring down the launcher. Tool discovery uses
``ast.parse`` to read ``TOOL_NAME`` and the module docstring without
executing arbitrary code.
"""

from __future__ import annotations

import ast
import json
import logging
import os
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Iterator, Optional

import customtkinter as ctk
import psutil
from tkinter import messagebox

from tools._common import ui_theme as theme
from tools._common.app_windows import app_windows, ask_to_close, bring_to_front
from tools._common.atomic_io import atomic_write_json, read_json
from tools._common.logging import get_log_dir, get_logger
from tools._common.ui_fast import run_in_steps
from tools._common.watcher import Watcher
from tools._common.watcher_ui import WatchLines, WatchNotes, WatchView

# -------------------- Global Configuration --------------------
BASE_DIR = Path(__file__).resolve().parent
TOOL_FOLDER = BASE_DIR / "tools"
FAVORITES_PATH = BASE_DIR / "favorites.json"
LAUNCH_COUNTS_PATH = BASE_DIR / "launch_counts.json"
TOOL_CACHE_PATH = BASE_DIR / "tool_cache.json"
WATCHER_PATH = BASE_DIR / "watcher.json"
MAX_COLUMNS = 4
# FFmpeg Studio may need up to 30 s to finish a video file.
CLOSE_TIMEOUT_S = 35.0
# An app that closed its window but is still saving gets this long.
SAVE_TIMEOUT_S = 8.0
# A tool without a window after this time is stuck, not starting.
START_TIMEOUT_S = 20.0
# What a program returns when Windows signs out or shuts down (0x40010004).
WINDOWS_SESSION_END = 1073807364
CARD_WIDTH = 290  # a column is at least this wide

log = get_logger("launcher")

# -------------------- Smart Icon Mapping --------------------
# The first word found in the tool's name wins, so the special ones come first.
ICON_MAP = {
    "intrusion": "🛡",
    "network": "🌐",
    "lock": "🔐",
    "dice": "🎲",
    "cleaner": "🧹",
    "folder": "📁",
    "ffmpeg": "🎬",
    "health": "📊",
    "security": "🔎",
    "monitor": "📊",
}


def get_icon(name: str) -> str:
    """Return an emoji icon for the given tool name."""
    name_lower = name.lower()
    for key, icon in ICON_MAP.items():
        if key in name_lower:
            return icon
    return "🛠️"


def matches_search(tool: dict, query: str) -> bool:
    """Return True when *query* (lower case) is in the name, text, search words or file name."""
    fields = ("name", "description", "search_words", "filename")
    return any(query in (tool.get(field) or "").lower() for field in fields)


# -------------------- AST-based tool discovery --------------------

def _extract_string_assign(node: ast.Assign, target_name: str) -> Optional[str]:
    """Return the string value assigned to *target_name* on this node, else None."""
    if not isinstance(node.value, ast.Constant) or not isinstance(node.value.value, str):
        return None
    for tgt in node.targets:
        if isinstance(tgt, ast.Name) and tgt.id == target_name:
            return node.value.value
    return None


def _parse_tool_metadata(path: Path) -> Optional[dict]:
    """Parse *path* with ``ast`` and extract TOOL_NAME, TOOL_DESC/description, docstring.

    Args:
        path: Path to a ``.py`` file under the tools folder.

    Returns:
        A dict with keys ``name``, ``description``, ``search_words``,
        ``filename``, ``path``, ``id``, or None if the file is not a valid tool (parse error, no ``TOOL_NAME``,
        no ``run_tool`` defined) or says with ``TOOL_PART_OF`` that another
        tool contains it.
    """
    try:
        source = path.read_text(encoding="utf-8")
    except Exception as exc:
        log.warning("failed to read %s: %s", path, exc)
        return None

    try:
        tree = ast.parse(source, filename=str(path))
    except SyntaxError as exc:
        log.warning("failed to parse %s: %s", path, exc)
        return None

    tool_name: Optional[str] = None
    tool_desc: Optional[str] = None
    tool_desc_alt: Optional[str] = None
    search_words = ""
    has_run_tool = False

    for node in tree.body:
        if isinstance(node, ast.Assign):
            if _extract_string_assign(node, "TOOL_PART_OF"):
                return None
            if tool_name is None:
                tool_name = _extract_string_assign(node, "TOOL_NAME")
            if tool_desc is None:
                tool_desc = _extract_string_assign(node, "TOOL_DESC")
            if tool_desc_alt is None:
                tool_desc_alt = _extract_string_assign(node, "TOOL_DESCRIPTION")
            search_words = search_words or _extract_string_assign(node, "TOOL_SEARCH_WORDS") or ""
        elif isinstance(node, ast.FunctionDef) and node.name == "run_tool":
            has_run_tool = True

    if tool_name is None or not has_run_tool:
        return None

    docstring = ast.get_docstring(tree) or ""
    description = (tool_desc or tool_desc_alt or "").strip()
    if not description and docstring:
        description = docstring.splitlines()[0].strip()

    return {
        "name": tool_name,
        "description": description,
        "search_words": search_words,
        "filename": path.name,
        "path": str(path),
        "id": path.name,
    }


def discover_tools(
    tool_folder: Path, cache_path: Optional[Path] = None
) -> tuple[list[dict], list[dict]]:
    """Discover tools under *tool_folder* without executing their code.

    Args:
        tool_folder: Directory containing tool ``.py`` files.
        cache_path: Optional JSON file that remembers what each tool file
            contained. A file with the same size and date is not parsed again.

    Returns:
        Tuple ``(tools, failures)``. ``tools`` is a list of dicts ready for
        display. ``failures`` is a list of ``{"filename", "error"}`` for
        files that looked like tools but failed to parse.
    """
    tools: list[dict] = []
    failures: list[dict] = []

    if not tool_folder.is_dir():
        return tools, failures

    old_cache = read_json(cache_path, default={}) if cache_path else {}
    if not isinstance(old_cache, dict):
        old_cache = {}
    cache: dict[str, dict] = {}

    for entry in sorted(tool_folder.iterdir()):
        if entry.is_dir():
            continue
        if entry.suffix != ".py":
            continue
        if entry.name.startswith("_"):
            continue

        st = entry.stat()
        stamp = [st.st_mtime_ns, st.st_size]
        known = old_cache.get(str(entry))
        if isinstance(known, dict) and known.get("stamp") == stamp:
            cache[str(entry)] = known
            if known.get("meta"):
                tools.append(dict(known["meta"]))
            continue

        try:
            meta = _parse_tool_metadata(entry)
        except Exception as exc:  # defensive: AST parsing should not raise
            log.warning("unexpected error discovering %s: %s", entry, exc)
            failures.append({"filename": entry.name, "error": str(exc)})
            continue

        if meta is None:
            # Could be a non-tool helper, a parse failure, or missing run_tool.
            # Differentiate by attempting a second parse to report errors clearly.
            try:
                ast.parse(entry.read_text(encoding="utf-8"), filename=str(entry))
            except SyntaxError as exc:
                failures.append({"filename": entry.name, "error": f"SyntaxError: {exc}"})
            else:
                cache[str(entry)] = {"stamp": stamp, "meta": None}
            continue

        tools.append(meta)
        cache[str(entry)] = {"stamp": stamp, "meta": dict(meta)}

    if cache_path and cache != old_cache:
        try:
            atomic_write_json(cache_path, cache)
        except OSError as exc:
            log.warning("could not save %s: %s", cache_path, exc)

    return tools, failures


# -------------------- Tool Loading Logic --------------------
class ToolboxApp(ctk.CTk):
    """Main launcher window."""

    def __init__(self) -> None:
        super().__init__()

        self.title("Automations Toolbox Pro")
        self.geometry("900x700")

        self.all_tools: list[dict] = []
        self.failed_tools: list[dict] = []
        self.filtered_tools: list[dict] = []
        self.favorites: set[str] = self._load_favorites()
        self.launch_counts: dict[str, int] = read_json(LAUNCH_COUNTS_PATH, default=None) or {}
        # Process tracking: tool_id -> Popen (single-instance enforcement)
        self._tool_procs: dict[str, subprocess.Popen] = {}
        self._started_at: dict[str, float] = {}
        self._closing = False
        # Reader threads that drain each subprocess's stderr into a file
        self._reader_threads: dict[str, threading.Thread] = {}
        # Cards are built once per tool, then only shown, hidden or moved.
        self._cards: dict[str, ctk.CTkFrame] = {}
        self._open_labels: dict[str, ctk.CTkLabel] = {}
        self._card_steps: Optional[Iterator[None]] = None
        self._empty_lbl: Optional[ctk.CTkLabel] = None

        self.watcher = Watcher(WATCHER_PATH)
        self._build_sidebar()
        self._build_main_content()
        self.watch_view = WatchView(self, self.watcher, self.watch_lines, self.watch_notes)

        # Initialize
        self._last_columns: Optional[int] = None
        self._resize_job: Optional[str] = None
        # Cards come right after the window shows, when its width is known.
        self.after(20, self.refresh_tools)
        self.watcher.start()
        self._start_stats_loop()
        self._start_proc_reaper()

        # Re-render grid on resize for a responsive layout (column-count based)
        self.bind("<Configure>", self._on_resize)

        # Keyboard shortcuts
        self.bind("<Control-f>", lambda _e: self.search_entry.focus_set())
        self.bind("<Control-F>", lambda _e: self.search_entry.focus_set())
        self.search_entry.bind("<Return>", self._launch_first_tool_shortcut)
        self.search_entry.bind("<Escape>", lambda _e: self._clear_search())

        # Terminate child tools on window close
        self.protocol("WM_DELETE_WINDOW", self._on_close)

    def _build_sidebar(self) -> None:
        self.sidebar = ctk.CTkFrame(self, width=200, corner_radius=0)
        self.sidebar.pack(side="left", fill="y")

        self.logo_label = ctk.CTkLabel(self.sidebar, text="Toolbox Pro", font=ctk.CTkFont(size=22, weight="bold"))
        self.logo_label.pack(anchor="w", padx=20, pady=(24, 18))

        self.fav_only_var = ctk.BooleanVar(value=False)
        self.fav_only_chk = ctk.CTkCheckBox(
            self.sidebar, text="Favorites only", variable=self.fav_only_var,
            command=self._apply_search)
        self.fav_only_chk.pack(padx=20, pady=(0, 24), anchor="w")

        ctk.CTkLabel(self.sidebar, text="This PC", font=ctk.CTkFont(size=12, weight="bold"),
                     text_color=theme.TEXT_FAINT).pack(anchor="w", padx=20)
        self.cpu_label, self.cpu_bar = self._build_meter("CPU")
        self.ram_label, self.ram_bar = self._build_meter("Memory")
        self.watch_lines = WatchLines(self.sidebar)
        self.watch_lines.pack(fill="x", padx=20, pady=(6, 0))

        self.quit_btn = ctk.CTkButton(self.sidebar, text="Exit", command=self._on_close)
        self.quit_btn.pack(side="bottom", pady=(5, 20), padx=20)
        self.troubleshoot_btn = ctk.CTkButton(self.sidebar, text="Troubleshoot", command=self.show_troubleshooting)
        self.troubleshoot_btn.pack(side="bottom", pady=5, padx=20)
        self.refresh_btn = ctk.CTkButton(self.sidebar, text="Refresh tools", command=self.refresh_tools)
        self.refresh_btn.pack(side="bottom", pady=5, padx=20)
        self.messages_btn = ctk.CTkButton(
            self.sidebar, text="Message settings", command=lambda: self.watch_view.open_settings())
        self.messages_btn.pack(side="bottom", pady=5, padx=20)

    def _build_meter(self, name: str) -> tuple[ctk.CTkLabel, ctk.CTkProgressBar]:
        """Build one "name ... 42%" line with a bar below it."""
        row = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(8, 0))
        ctk.CTkLabel(row, text=name, height=20).pack(side="left")
        value = ctk.CTkLabel(row, text="", height=20)
        value.pack(side="right")
        bar = ctk.CTkProgressBar(self.sidebar, height=4)
        bar.set(0)
        bar.pack(fill="x", padx=20, pady=(2, 0))
        return value, bar

    def _build_main_content(self) -> None:
        self.content_frame = ctk.CTkFrame(self, fg_color="transparent")
        self.content_frame.pack(side="right", fill="both", expand=True, padx=(16, 10), pady=(20, 12))

        self.header = ctk.CTkFrame(self.content_frame, fg_color="transparent")
        self.header.pack(fill="x", padx=(6, 12), pady=(0, 10))

        # No textvariable: CustomTkinter hides the hint text when there is one.
        self.search_entry = ctk.CTkEntry(
            self.header,
            placeholder_text="Search tools (Ctrl+F), Enter opens the first one",
            width=380,
            height=38,
        )
        self.search_entry.pack(side="left")
        self.search_entry.bind("<KeyRelease>", self._on_search_change)

        self.clear_search_btn = ctk.CTkButton(
            self.header, text="Clear", width=70, height=32, command=self._clear_search)
        self.clear_search_btn.pack(side="left", padx=(10, 0))

        # Tool count label on the right
        self.tool_count_label = ctk.CTkLabel(self.header, text="", text_color=theme.TEXT_MUTED)
        self.tool_count_label.pack(side="right", padx=(10, 0))

        # Tool Scroll Area
        self.scroll_canvas = ctk.CTkScrollableFrame(self.content_frame, corner_radius=0, fg_color="transparent")
        self.scroll_canvas.pack(fill="both", expand=True)
        # Appears between the search row and the cards when there is something to tell.
        self.watch_notes = WatchNotes(self.content_frame, self.header,
                                      open_tool=self._open_tool, tool_name=self._tool_name)

        # Inner grid frame
        self.grid_frame = ctk.CTkFrame(self.scroll_canvas, fg_color="transparent")
        self.grid_frame.pack(fill="both", expand=True)

    # -------------------- Layout helpers --------------------
    def _get_column_count(self) -> int:
        try:
            width = self.scroll_canvas.winfo_width() or self.content_frame.winfo_width()
        except Exception:
            width = 0

        if width <= 0:
            return 3

        cols = max(1, min(MAX_COLUMNS, width // CARD_WIDTH))
        return cols or 1

    def _on_resize(self, _event=None) -> None:
        try:
            new_cols = self._get_column_count()
        except Exception:
            return

        if new_cols == self._last_columns:
            return

        self._last_columns = new_cols

        if self._resize_job is not None:
            try:
                self.after_cancel(self._resize_job)
            except Exception:
                pass
        self._resize_job = self.after(60, self._apply_search)

    # -------------------- Favorites persistence --------------------
    def _load_favorites(self) -> set[str]:
        try:
            if not FAVORITES_PATH.exists():
                return set()
            with FAVORITES_PATH.open("r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                return {str(x) for x in data}
        except Exception:
            pass
        return set()

    def _save_favorites(self) -> None:
        try:
            data = sorted(self.favorites)
            with FAVORITES_PATH.open("w", encoding="utf-8") as f:
                json.dump(data, f, indent=2)
        except Exception:
            pass

    def _forget_removed_favorites(self) -> None:
        """Drop favorites whose file is gone. A tool that only fails to load keeps its star."""
        present = {t["id"] for t in self.all_tools} | {f["filename"] for f in self.failed_tools}
        if present and not self.favorites <= present:
            self.favorites &= present
            self._save_favorites()

    def _launch_first_tool_shortcut(self, _event=None) -> None:
        """Enter in the search box opens the best match, but only after a search."""
        if not self.search_entry.get().strip():
            return
        self._apply_search()  # typing and Enter can be faster than the search delay
        if self.filtered_tools:
            self._launch_tool(self.filtered_tools[0])

    def _apply_search(self) -> None:
        self._render_tools(self.search_entry.get())

    def _clear_search(self) -> None:
        self.search_entry.delete(0, "end")
        self._apply_search()

    def _on_search_change(self, *args) -> None:
        if hasattr(self, "_search_job") and self._search_job is not None:
            try:
                self.after_cancel(self._search_job)
            except Exception:
                pass

        self._search_job = self.after(80, self._apply_search)

    def load_tools(self) -> list[dict]:
        """Discover tools and the list of parse failures.

        Returns:
            A list of tool descriptor dicts.
        """
        tools, failures = discover_tools(TOOL_FOLDER, TOOL_CACHE_PATH)
        self.failed_tools = failures
        for t in tools:
            t["favorite"] = t["id"] in self.favorites
            t["launches"] = self.launch_counts.get(t["id"], 0)
        return tools

    def refresh_tools(self) -> None:
        """Read the tools folder again and rebuild every card."""
        self.all_tools = self.load_tools()
        self._forget_removed_favorites()
        for card in self._cards.values():
            card.destroy()
        self._cards.clear()
        self._open_labels.clear()
        self._apply_search()

    # -------------------- Subprocess plumbing --------------------
    def _log_path_for(self, tool_id: str, pid: int) -> Path:
        """Return the stderr log path for ``<tool>-<pid>.log``."""
        safe = tool_id.replace(os.sep, "_").replace(" ", "_")
        if safe.endswith(".py"):
            safe = safe[:-3]
        return get_log_dir() / f"{safe}-{pid}.log"

    def _stderr_reader(self, proc: subprocess.Popen, log_file: Path) -> None:
        """Drain a subprocess's stderr into ``log_file`` (runs in a thread)."""
        try:
            with log_file.open("w", encoding="utf-8") as f:
                assert proc.stderr is not None
                for line in iter(proc.stderr.readline, b""):
                    try:
                        f.write(line.decode("utf-8", errors="replace"))
                        f.flush()
                    except Exception:
                        break
        except Exception as exc:
            log.warning("stderr reader crashed for %s: %s", log_file.name, exc)

    def _launch_tool(self, tool_dict: dict) -> None:
        """Spawn the tool as a subprocess. Single-instance: focus existing run instead."""
        name = tool_dict.get("name", "Tool")
        tool_id = tool_dict.get("id") or tool_dict.get("filename") or ""
        path = tool_dict.get("path")

        if not tool_id or not path:
            messagebox.showerror("Tool launch failed", f"Missing path for '{name}'.")
            return

        # Single-instance: show the window that is already open.
        existing = self._tool_procs.get(tool_id)
        if existing is not None and existing.poll() is None:
            if bring_to_front(existing.pid):
                return
            if time.monotonic() - self._started_at.get(tool_id, 0.0) < START_TIMEOUT_S:
                return  # still starting; its window comes by itself
            if not messagebox.askyesno(
                    "Not answering",
                    f"'{name}' is running but has no window.\n\nEnd it and start it again?",
                    parent=self):
                return
            self._terminate(existing)

        # Purge any stale entry before spawning a new process.
        self._tool_procs.pop(tool_id, None)

        try:
            creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            proc = subprocess.Popen(
                [sys.executable, "-m", "tools._runner", str(path)],
                cwd=str(BASE_DIR),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=creation_flags,
            )
        except Exception as exc:
            log.exception("failed to spawn %s", tool_id)
            messagebox.showerror(
                "Tool launch failed",
                f"An error occurred while launching '{name}':\n\n{exc}",
            )
            return

        self._tool_procs[tool_id] = proc
        self._started_at[tool_id] = time.monotonic()
        self._show_open(tool_id, True)
        self._count_launch(tool_id)
        log_file = self._log_path_for(tool_id, proc.pid)

        reader = threading.Thread(
            target=self._stderr_reader,
            args=(proc, log_file),
            daemon=True,
            name=f"stderr-{tool_id}",
        )
        reader.start()
        self._reader_threads[tool_id] = reader

        log.info("spawned %s pid=%d log=%s", tool_id, proc.pid, log_file)

    def _open_tool(self, tool_id: str) -> None:
        """Open the tool with this id, if it is there."""
        for tool in self.all_tools:
            if tool["id"] == tool_id:
                self._launch_tool(tool)
                return

    def _tool_name(self, tool_id: str) -> str:
        """Return the tool's name, or "" when it is missing."""
        return next((t["name"] for t in self.all_tools if t["id"] == tool_id), "")

    def _show_open(self, tool_id: str, is_open: bool) -> None:
        """Mark the tool's card as open, or not."""
        label = self._open_labels.get(tool_id)
        if label is not None:
            label.configure(text="Open" if is_open else "")

    def _count_launch(self, tool_id: str) -> None:
        """Remember how often a tool is used; the next start sorts by it."""
        self.launch_counts[tool_id] = self.launch_counts.get(tool_id, 0) + 1
        try:
            atomic_write_json(LAUNCH_COUNTS_PATH, self.launch_counts)
        except OSError as exc:
            log.warning("could not save %s: %s", LAUNCH_COUNTS_PATH, exc)

    def _start_proc_reaper(self) -> None:
        """Poll every 500ms for exited children so we can surface crash toasts."""
        if self._closing:
            return  # tools end now because the launcher asked them to
        self._reap_dead_procs()
        try:
            self.after(500, self._start_proc_reaper)
        except Exception:
            # The app is being torn down; stop polling.
            pass

    def _reap_dead_procs(self) -> None:
        for tool_id, proc in list(self._tool_procs.items()):
            rc = proc.poll()
            if rc is None:
                continue
            self._tool_procs.pop(tool_id, None)
            self._reader_threads.pop(tool_id, None)
            self._show_open(tool_id, False)
            if rc == WINDOWS_SESSION_END:
                log.info("tool %s ended with the Windows session pid=%d", tool_id, proc.pid)
            elif rc != 0:
                self._notify_crash(tool_id, proc.pid, rc)
            else:
                log.info("tool %s exited cleanly pid=%d", tool_id, proc.pid)

    def _display_name(self, tool_id: str) -> str:
        """Return the tool's name as the cards show it."""
        for t in self.all_tools:
            if t.get("id") == tool_id:
                return t.get("name") or tool_id
        return tool_id

    def _notify_crash(self, tool_id: str, pid: int, rc: int) -> None:
        """Surface a crash to the user and point at the log file.

        Exit codes:
        - 1: Tool raised an exception at runtime
        - 2: Invalid arguments to _runner
        - 3: Tool failed to load (import/syntax error)
        """
        log_file = self._log_path_for(tool_id, pid)
        display_name = self._display_name(tool_id)
        log.warning("tool %s exited rc=%d pid=%d", tool_id, rc, pid)

        if rc == 3:
            message = (
                f"'{display_name}' failed to load (import or syntax error).\n\n"
                f"Log: {log_file}\n\n"
                f"Open log folder?"
            )
        else:
            message = (
                f"'{display_name}' exited unexpectedly (code {rc}).\n\n"
                f"Log: {log_file}\n\n"
                f"Open log folder?"
            )
        try:
            open_folder = messagebox.askyesno(
                f"{display_name} exited unexpectedly",
                message,
            )
        except Exception:
            return

        if open_folder:
            self._open_path(log_file.parent)

    @staticmethod
    def _open_path(path: Path) -> None:
        """Open *path* in the platform's file explorer."""
        try:
            if sys.platform == "win32":
                os.startfile(str(path))  # type: ignore[attr-defined]
            elif sys.platform == "darwin":
                subprocess.Popen(["open", str(path)])
            else:
                subprocess.Popen(["xdg-open", str(path)])
        except Exception as exc:
            log.warning("could not open %s: %s", path, exc)

    def _on_close(self) -> None:
        """Close the open tools like their X button does, then exit."""
        if self._closing:
            return
        running = {tid: p for tid, p in self._tool_procs.items() if p.poll() is None}
        if running:
            names = "\n".join(f"- {self._display_name(tid)}" for tid in running)
            if not messagebox.askokcancel(
                "Close the toolbox?",
                f"These apps are open and will close too:\n\n{names}\n\n"
                "A recording is stopped and saved first.",
                parent=self, icon="warning", default="cancel",
            ):
                return
        self._closing = True
        self.watcher.stop()
        self.withdraw()
        for proc in running.values():
            if not ask_to_close(proc.pid):
                self._terminate(proc)
        now = time.monotonic()
        self._wait_for_tools(
            {proc: now + SAVE_TIMEOUT_S for proc in running.values()},
            now + CLOSE_TIMEOUT_S)

    @staticmethod
    def _terminate(proc: subprocess.Popen) -> None:
        try:
            proc.terminate()
        except OSError as exc:
            log.warning("could not end pid=%d: %s", proc.pid, exc)

    def _wait_for_tools(self, save_until: dict[subprocess.Popen, float],
                        deadline: float) -> None:
        """Wait, hidden, until every tool has ended; end what does not."""
        now = time.monotonic()
        waiting: dict[subprocess.Popen, float] = {}
        for proc, until in save_until.items():
            if proc.poll() is not None:
                continue
            if app_windows(proc.pid):
                until = now + SAVE_TIMEOUT_S  # the clock starts once the window is gone
            if now >= min(until, deadline):
                self._terminate(proc)
            else:
                waiting[proc] = until
        if waiting:
            self.after(200, lambda: self._wait_for_tools(waiting, deadline))
            return
        try:
            self.destroy()
        except Exception:
            pass
        self.quit()

    def _render_tools(self, filter_query: str = "") -> None:
        """Show the tools that match the search, favorites first."""
        # Build filtered list
        fq = (filter_query or "").strip().lower()
        base = [t for t in self.all_tools if matches_search(t, fq)]

        # Apply favorites-only filter if enabled
        if getattr(self, "fav_only_var", None) is not None and self.fav_only_var.get():
            filtered = [t for t in base if t.get("favorite")]
        else:
            filtered = base

        # Favorites first, then what is used most
        filtered.sort(key=lambda t: (not t.get("favorite"), -t.get("launches", 0), t["name"].lower()))

        # Keep for keyboard shortcut launch
        self.filtered_tools = filtered

        # Update header stats
        total = len(self.all_tools)
        shown = len(filtered)
        if total == 0:
            self.tool_count_label.configure(text="No tools found in /tools folder")
        else:
            if fq:
                self.tool_count_label.configure(text=f"Showing {shown} of {total} tools")
            else:
                self.tool_count_label.configure(text=f"{total} tools")

        if self._card_steps is not None:
            self._card_steps.close()

        wanted = {t["id"] for t in filtered}
        for tool_id, card in self._cards.items():
            if tool_id not in wanted:
                card.grid_remove()

        columns = self._last_columns = self._get_column_count()
        for c in range(MAX_COLUMNS):
            self.grid_frame.grid_columnconfigure(c, weight=1 if c < columns else 0)

        if not filtered:
            if self._empty_lbl is None:
                self._empty_lbl = ctk.CTkLabel(
                    self.grid_frame,
                    text="No tools match your filters.",
                    font=ctk.CTkFont(size=16, weight="bold"),
                    text_color=theme.TEXT_MUTED,
                )
            self._empty_lbl.grid(row=0, column=0, columnspan=columns, pady=40)
            return
        if self._empty_lbl is not None:
            self._empty_lbl.grid_remove()

        self._card_steps = self._place_cards(filtered, columns)
        run_in_steps(self, self._card_steps)

    def _place_cards(self, tools: list[dict], columns: int) -> Iterator[None]:
        """Build missing cards, pausing after each so the window can paint, then place all.

        Placing them together costs one layout pass; one by one costs a pass per card.
        """
        for tool in tools:
            if tool["id"] not in self._cards:
                self._cards[tool["id"]] = self._build_card(tool)
                yield
        for i, tool in enumerate(tools):
            self._cards[tool["id"]].grid(
                row=i // columns, column=i % columns, padx=6, pady=5, sticky="nsew")

    def _build_card(self, tool: dict) -> ctk.CTkFrame:
        """Build the card for one tool. A click anywhere but the star opens the tool."""
        tool_id = tool["id"]
        card = ctk.CTkFrame(self.grid_frame, height=80, corner_radius=8, fg_color=theme.SURFACE)
        card.grid_propagate(False)
        card.grid_columnconfigure(1, weight=1)
        card.grid_rowconfigure(1, weight=1)

        icon = ctk.CTkLabel(card, text=get_icon(tool["name"]), width=34, font=ctk.CTkFont(size=24))
        icon.grid(row=0, column=0, rowspan=2, padx=(12, 8))
        name = ctk.CTkLabel(card, text=tool["name"], height=20, anchor="w",
                            font=ctk.CTkFont(size=13, weight="bold"))
        name.grid(row=0, column=1, sticky="ew", pady=(9, 0))
        desc = ctk.CTkLabel(card, text=tool.get("description") or "", anchor="nw", justify="left",
                            font=ctk.CTkFont(size=12), text_color=theme.TEXT_MUTED)
        desc.grid(row=1, column=1, sticky="nsew", pady=(1, 6))

        star = ctk.CTkButton(card, text="★" if tool.get("favorite") else "☆", width=30, height=26,
                             fg_color="transparent", command=lambda: self._toggle_favorite(tool, star))
        star.grid(row=0, column=2, padx=(4, 6), pady=(6, 0))
        is_open = ctk.CTkLabel(card, text="", height=18, font=ctk.CTkFont(size=12, weight="bold"),
                               text_color=theme.GOOD)
        is_open.grid(row=1, column=2, padx=(4, 8), sticky="s", pady=(0, 8))
        self._open_labels[tool_id] = is_open
        proc = self._tool_procs.get(tool_id)
        self._show_open(tool_id, proc is not None and proc.poll() is None)

        def fit_text(event) -> None:
            scale = ctk.ScalingTracker.get_widget_scaling(card)
            width = int(event.width / scale) - 98  # icon, star and margins
            if width > 60 and desc.cget("wraplength") != width:
                desc.configure(wraplength=width)

        card.bind("<Configure>", fit_text)
        for widget in (card, icon, name, desc, is_open):
            widget.bind("<Button-1>", lambda _e: self._launch_tool(tool))
            widget.configure(cursor="hand2")
        for widget in (card, icon, name, desc, is_open, star):
            widget.bind("<Enter>", lambda _e: card.configure(fg_color=theme.CONTROL))
            widget.bind("<Leave>", lambda _e: card.configure(fg_color=theme.SURFACE))
        return card

    def _toggle_favorite(self, tool: dict, star: ctk.CTkButton) -> None:
        tool["favorite"] = not tool.get("favorite")
        if tool["favorite"]:
            self.favorites.add(tool["id"])
        else:
            self.favorites.discard(tool["id"])
        star.configure(text="★" if tool["favorite"] else "☆")
        self._save_favorites()
        self.after(100, self._apply_search)

    def _start_stats_loop(self) -> None:
        def poll():
            try:
                cpu = psutil.cpu_percent()
                ram = psutil.virtual_memory().percent
                self.cpu_label.configure(text=f"{cpu:.0f}%")
                self.ram_label.configure(text=f"{ram:.0f}%")
                self.cpu_bar.set(cpu / 100)
                self.ram_bar.set(ram / 100)
            except Exception:
                pass
            try:
                self.watch_view.refresh()
            except Exception:  # noqa: BLE001 - boundary: the meters go on without the watcher
                log.exception("the watcher could not be shown")
            self.after(2000, poll)
        poll()

    def show_troubleshooting(self) -> None:
        """Show troubleshooting information for failed tools."""
        troubleshoot_window = ctk.CTkToplevel(self)
        troubleshoot_window.title("Tool Troubleshooting")
        troubleshoot_window.geometry("600x400")

        main_frame = ctk.CTkFrame(troubleshoot_window)
        main_frame.pack(fill="both", expand=True, padx=20, pady=20)

        title = ctk.CTkLabel(main_frame, text="🔧 Tool Troubleshooting", font=ctk.CTkFont(size=18, weight="bold"))
        title.pack(pady=(0, 20))

        scroll_frame = ctk.CTkScrollableFrame(main_frame, height=300)
        scroll_frame.pack(fill="both", expand=True)

        info_frame = ctk.CTkFrame(scroll_frame)
        info_frame.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(info_frame, text="📊 System Information", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=10, pady=(10, 5))

        system_info = [
            f"Python Version: {sys.version}",
            f"Platform: {sys.platform}",
            f"Tools Folder: {TOOL_FOLDER}",
            f"Tools Folder Exists: {TOOL_FOLDER.exists()}",
            f"Log Folder: {get_log_dir()}",
        ]

        for info in system_info:
            ctk.CTkLabel(info_frame, text=f"• {info}", font=ctk.CTkFont(size=12)).pack(anchor="w", padx=20, pady=2)

        if self.failed_tools:
            failed_frame = ctk.CTkFrame(scroll_frame)
            failed_frame.pack(fill="x", pady=(0, 10))

            ctk.CTkLabel(failed_frame, text="❌ Failed Tools", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=10, pady=(10, 5))

            for tool in self.failed_tools:
                tool_info = ctk.CTkFrame(failed_frame)
                tool_info.pack(fill="x", padx=20, pady=5)

                ctk.CTkLabel(tool_info, text=f"📁 {tool['filename']}", font=ctk.CTkFont(size=12, weight="bold")).pack(anchor="w", padx=10, pady=(5, 2))
                ctk.CTkLabel(tool_info, text=f"⚠️ Error: {tool['error']}", font=ctk.CTkFont(size=12), text_color=theme.BAD).pack(anchor="w", padx=20, pady=(2, 5))
        else:
            success_frame = ctk.CTkFrame(scroll_frame)
            success_frame.pack(fill="x", pady=(0, 10))

            ctk.CTkLabel(success_frame, text="✅ All Tools Loaded Successfully", font=ctk.CTkFont(size=14, weight="bold"), text_color=theme.GOOD).pack(anchor="w", padx=10, pady=10)
            ctk.CTkLabel(success_frame, text="No tool loading errors detected.", font=ctk.CTkFont(size=12)).pack(anchor="w", padx=20, pady=(0, 10))

        success_count = len(self.all_tools)
        total_files = 0
        if TOOL_FOLDER.exists():
            total_files = len([f for f in TOOL_FOLDER.iterdir() if f.suffix == ".py" and not f.name.startswith("_")])

        stats_frame = ctk.CTkFrame(scroll_frame)
        stats_frame.pack(fill="x", pady=(0, 10))

        ctk.CTkLabel(stats_frame, text="📈 Loading Statistics", font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=10, pady=(10, 5))
        ctk.CTkLabel(stats_frame, text=f"• Total Python files: {total_files}", font=ctk.CTkFont(size=12)).pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(stats_frame, text=f"• Successfully loaded: {success_count}", font=ctk.CTkFont(size=12), text_color=theme.GOOD).pack(anchor="w", padx=20, pady=2)
        ctk.CTkLabel(stats_frame, text=f"• Failed to load: {len(self.failed_tools)}", font=ctk.CTkFont(size=12), text_color=theme.BAD).pack(anchor="w", padx=20, pady=(2, 10))

        close_btn = ctk.CTkButton(main_frame, text="Close", command=troubleshoot_window.destroy)
        close_btn.pack(pady=(20, 0))


if __name__ == "__main__":
    theme.apply_app_theme()
    app = ToolboxApp()
    app.mainloop()
