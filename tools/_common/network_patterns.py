"""The Stability Monitor's "Patterns" tab.

- Reads the incidents from the monitor's database, or export files from a folder
- Shows at which hours incidents start, which kinds there are and how long they last
- Shows which kind of incident often follows another one
- Saves the analysis as JSON
"""

import sqlite3
import statistics
import threading
import time
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

import customtkinter as ctk
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from tools._common import ui_theme as theme
from tools._common.atomic_io import atomic_write_json
from tools._common.exceptions import narrow_excepts
from tools._common.logging import get_logger
from tools._common.nsm_history import load_exports
from tools._common.threadsafe import safe_after

log = get_logger("network_patterns")

FRESH_S = 300.0  # opening the tab reads again after this long

# What the monitor's category names mean.
KIND_NAMES = {
    "DEGRADED": "Slow or losing data",
    "GATEWAY": "Router not answering",
    "DNS": "Address lookup failing",
    "ISP": "Internet provider down",
    "LINK": "This PC not connected",
    "SECURITY": "Security warning",
}


def kind_name(category: str) -> str:
    """Return a category in plain words, or as it is when it is not known."""
    return KIND_NAMES.get(category, category.capitalize())


def format_length(seconds: Optional[float]) -> str:
    """Return a duration such as ``45 s``, ``12 min`` or ``3.2 h``."""
    if seconds is None:
        return "-"
    if seconds < 60:
        return f"{seconds:.0f} s"
    if seconds < 3600:
        return f"{seconds / 60:.0f} min"
    return f"{seconds / 3600:.1f} h"


def read_incidents(db_path: Path) -> List[Dict]:
    """Return start, end and category of every incident in the monitor's database.

    Raises:
        sqlite3.Error: The database is missing or damaged.
    """
    names = ("start_time", "end_time", "category")
    with closing(sqlite3.connect(f"{Path(db_path).resolve().as_uri()}?mode=ro", uri=True)) as db:
        return [dict(zip(names, row)) for row in db.execute(f"SELECT {', '.join(names)} FROM incidents")]


@lru_cache(maxsize=65536)
def _moment(text: str) -> datetime:
    """Return the time in *text*. The analyses ask for the same times again and again."""
    return datetime.strptime(text, "%Y-%m-%d %H:%M:%S")


class NetworkPatternAnalyzer:
    """Headline numbers, a chart per hour and two tables, inside *parent*.

    Args:
        parent: The frame to fill.
        db_path: The monitor's incident database.
    """

    def __init__(self, parent: Any, db_path: Path):
        self.root = parent
        self._db_path = Path(db_path)
        self._read_at: Optional[float] = None
        self._is_reading = False

        self.analysis_results: Dict[str, Any] = {}
        self.files_read = 0
        self._hours: List[int] = []
        self._hover: Optional[int] = None

        self._build_ui()
        self.refresh()

    # ---------- Window ----------

    def _build_ui(self) -> None:
        page = ctk.CTkFrame(self.root, fg_color="transparent")
        page.pack(fill="both", expand=True, padx=8, pady=4)

        top = ctk.CTkFrame(page, fg_color="transparent")
        top.pack(fill="x")
        self.save_button = ctk.CTkButton(top, text="Save analysis", width=110,
                                         command=self.export_analysis, state="disabled")
        self.save_button.pack(side="right")
        self.folder_button = ctk.CTkButton(top, text="Read export files", width=120,
                                           command=self._choose_folder)
        self.folder_button.pack(side="right", padx=8)
        self.refresh_button = ctk.CTkButton(top, text="Refresh", width=80, command=self.load)
        self.refresh_button.pack(side="right")
        self.status_label = ctk.CTkLabel(top, text="", text_color=theme.TEXT_MUTED,
                                         anchor="w", justify="left", wraplength=760)
        self.status_label.pack(side="left", fill="x", expand=True)

        tiles = ctk.CTkFrame(page, fg_color="transparent")
        tiles.pack(fill="x", pady=(8, 0))
        self._tiles: Dict[str, Any] = {}
        for column, (name, title) in enumerate((("count", "Incidents"), ("days", "Days with incidents"),
                                                ("hour", "Busiest hour"), ("length", "Typical length"))):
            tiles.columnconfigure(column, weight=1, uniform="tile")
            card = ctk.CTkFrame(tiles, fg_color=theme.SURFACE)
            card.grid(row=0, column=column, sticky="ew", padx=(0 if column == 0 else 8, 0))
            ctk.CTkLabel(card, text=title, text_color=theme.TEXT_MUTED).pack(anchor="w", padx=14, pady=(8, 0))
            value = ctk.CTkLabel(card, text="-", font=(theme.FONT_FAMILY, 24, "bold"))
            value.pack(anchor="w", padx=14)
            note = ctk.CTkLabel(card, text="", text_color=theme.TEXT_FAINT, font=(theme.FONT_FAMILY, 11))
            note.pack(anchor="w", padx=14, pady=(0, 8))
            self._tiles[name] = (value, note)

        ctk.CTkLabel(page, text="Incidents by hour of the day",
                     font=(theme.FONT_FAMILY, 14, "bold")).pack(anchor="w", pady=(8, 0))
        ctk.CTkLabel(page, text="Hours when the monitor was not running count as zero.",
                     text_color=theme.TEXT_FAINT, font=(theme.FONT_FAMILY, 11)).pack(anchor="w")
        self.chart = tk.Canvas(page, height=170, bg=theme.INSET, highlightthickness=0)
        self.chart.pack(fill="x", pady=(4, 0))
        self.chart.bind("<Configure>", lambda _e: self._draw_hours())
        self.chart.bind("<Motion>", self._point_at)
        self.chart.bind("<Leave>", self._point_at)

        tables = ctk.CTkFrame(page, fg_color="transparent")
        tables.pack(fill="both", expand=True, pady=(8, 0))
        tables.rowconfigure(1, weight=1)
        tables.columnconfigure((0, 1), weight=1, uniform="table")
        self.kinds = self._table(tables, 0, "What goes wrong", (
            ("kind", "KIND", 170), ("count", "COUNT", 70), ("share", "SHARE", 60),
            ("typical", "TYPICAL", 70), ("longest", "LONGEST", 70)))
        self.follows = self._table(tables, 1, "What follows within 10 minutes", (
            ("first", "FIRST", 160), ("then", "THEN", 160),
            ("count", "COUNT", 60), ("share", "SHARE", 60)))

    def _table(self, parent: Any, column: int, title: str, columns: tuple) -> ttk.Treeview:
        """Build one titled table; text columns left, numbers right."""
        pad = (0, 8) if column == 0 else (8, 0)
        ctk.CTkLabel(parent, text=title, font=(theme.FONT_FAMILY, 14, "bold")).grid(
            row=0, column=column, sticky="w", padx=pad, pady=(0, 4))
        table = ttk.Treeview(parent, columns=[c[0] for c in columns], show="headings", height=5)
        for name, heading, width in columns:
            side = "w" if name in ("kind", "first", "then") else "e"
            table.heading(name, text=heading, anchor=side)
            table.column(name, width=width, anchor=side, stretch=side == "w")
        table.grid(row=1, column=column, sticky="nsew", padx=pad)
        return table

    # ---------- Loading ----------

    def _choose_folder(self) -> None:
        folder = filedialog.askdirectory(title="Folder with export files", parent=self.root)
        if folder:
            self.load(Path(folder))

    def refresh(self) -> None:
        """Read the database, unless that was done a moment ago."""
        if self._read_at is None or time.monotonic() - self._read_at > FRESH_S:
            self.load()

    def load(self, folder: Optional[Path] = None) -> None:
        """Read and analyze the incidents without stopping the window.

        Args:
            folder: Read the export files in it. None reads the monitor's database.
        """
        if self._is_reading:
            return
        self._is_reading = True
        self._read_at = time.monotonic()
        self.folder_button.configure(state="disabled")
        self.status_label.configure(text=f"Reading the exports in {folder} ..." if folder else "Reading the incidents ...")

        def work() -> None:
            unreadable: List[str] = []
            results: Dict[str, Any] = {}
            files = 0
            try:
                if folder is None:
                    incidents = read_incidents(self._db_path)
                else:
                    files = len(list(folder.glob("*.json")))
                    incidents = load_exports(folder, unreadable)
                if incidents:
                    results = self.analyze(incidents)
            except Exception:  # noqa: BLE001 - a thread's error must reach the window
                log.exception("analysis of %s failed", folder or self._db_path)
                files = -1
            safe_after(self.root, 0, lambda: self._show(folder, files, unreadable, results))

        threading.Thread(target=work, daemon=True, name="patterns").start()

    def analyze(self, incidents: List[Dict]) -> Dict[str, Any]:
        """Run every analysis on *incidents*."""
        return {
            'summary': self._analyze_summary(incidents),
            'time_distribution': self._analyze_time_distribution(incidents),
            'category_frequency': self._analyze_category_frequency(incidents),
            'average_duration': self._analyze_average_duration(incidents),
            'length': self._analyze_length(incidents),
            'repeating_time_windows': self._analyze_repeating_time_windows(incidents),
            'sequential_correlations': self._analyze_sequential_correlations(incidents)
        }

    def _show(self, folder: Optional[Path], files: int, unreadable: List[str], results: Dict[str, Any]) -> None:
        """Put the results in the window (runs on the window's own thread)."""
        self._is_reading = False
        self.folder_button.configure(state="normal")
        if not results:
            source = str(folder) if folder else "The history"
            why = ("could not be read; the log file has the details" if files < 0
                   else "has no incidents yet" if files or folder is None else "has no export files")
            self.status_label.configure(text=f"{source} {why}.")
            return
        self.analysis_results, self.files_read = results, files - len(unreadable)
        self.save_button.configure(state="normal")
        text = (f"{self.files_read} export files from {folder}" if folder
                else "Everything this monitor recorded, as of " + datetime.now().strftime("%H:%M"))
        if unreadable:
            text += f". Skipped {len(unreadable)} that could not be read: {', '.join(unreadable[:3])}"
        self.status_label.configure(text=text)

        summary, length = results['summary'], results['length']
        self._hours = [results['time_distribution'][f"{h:02d}"] for h in range(24)]
        top = max(range(24), key=self._hours.__getitem__)
        total = summary['total_incidents']
        for name, value, note in (
                ("count", f"{total:,}", f"{total / max(1, summary['days']):.0f} per day"),
                ("days", str(summary['days']), summary['date_range']),
                ("hour", f"{top:02d} to {(top + 1) % 24:02d} h", f"{self._hours[top]:,} incidents"),
                ("length", format_length(length['all']['typical']), "half are shorter, half longer")):
            for label, words in zip(self._tiles[name], (value, note)):
                label.configure(text=words)
        self._draw_hours()

        self.kinds.delete(*self.kinds.get_children())
        for category, count in sorted(results['category_frequency'].items(), key=lambda x: -x[1]):
            spread = length.get(category, {})
            self.kinds.insert("", "end", values=(
                kind_name(category), f"{count:,}", f"{count / total:.0%}" if count / total >= .01 else "< 1%",
                format_length(spread.get('typical')), format_length(spread.get('longest'))))
        self.follows.delete(*self.follows.get_children())
        for pair in results['sequential_correlations'][:12]:
            first, then = pair['pattern'].split(" \u2192 ")
            self.follows.insert("", "end", values=(
                kind_name(first), kind_name(then), f"{pair['occurrences']:,}",
                f"{pair['percentage']:.0f}%" if pair['percentage'] >= 1 else "< 1%"))

    # ---------- Chart ----------

    def _point_at(self, event: Any) -> None:
        """Remember which hour the mouse is on, and show its number."""
        left, right = self._plot_sides()
        inside = left <= event.x < right and str(event.type) != "Leave"
        hour = int((event.x - left) / (right - left) * 24) if inside else None
        if hour != self._hover:
            self._hover = hour
            self._draw_hours()

    def _plot_sides(self) -> tuple:
        return 52, max(76, self.chart.winfo_width() - 12)

    def _draw_hours(self) -> None:
        """Draw the 24 bars at the canvas's present size."""
        c = self.chart
        c.delete("all")
        if not self._hours or c.winfo_width() < 100:
            return
        left, right = self._plot_sides()
        top, bottom = 26, c.winfo_height() - 24
        step = _round_step(max(self._hours) / 4)
        ceiling = step * max(1, -(-max(self._hours) // step))
        small = (theme.FONT_FAMILY, 9)

        def y(value: float) -> float:
            return bottom - value / ceiling * (bottom - top)

        for value in range(0, int(ceiling) + 1, step):
            c.create_line(left, y(value), right, y(value), fill=theme.BORDER if value else theme.TEXT_FAINT)
            c.create_text(left - 8, y(value), text=f"{value:,}", anchor="e", fill=theme.TEXT_FAINT, font=small)
        slot = (right - left) / 24
        peak = max(range(24), key=self._hours.__getitem__)
        for hour, count in enumerate(self._hours):
            x = left + hour * slot
            on = hour == self._hover
            if count:
                c.create_rectangle(x + slot * .15, min(y(count), bottom - 2), x + slot * .85, bottom,
                                   fill=theme.INFO if on else theme.ACCENT, outline="")
            c.create_text(x + slot / 2, bottom + 12, text=f"{hour:02d}", font=small,
                          fill=theme.TEXT if on else theme.TEXT_FAINT)
            # The number of the busiest hour, and of the one under the mouse.
            if on or (hour == peak and self._hover is None):
                number = c.create_text(x + slot / 2, y(count) - 11, text=f"{count:,}",
                                       fill=theme.TEXT, font=(theme.FONT_FAMILY, 9, "bold"))
                # A patch behind it, so no grid line runs through the number.
                c.create_rectangle(c.bbox(number), fill=theme.INSET, outline="")
                c.tag_raise(number)

    # ---------- Analysis ----------

    def _analyze_summary(self, incidents: List[Dict]) -> Dict[str, Any]:
        """Generate summary statistics"""
        return {
            'total_incidents': len(incidents),
            'days': len({(inc.get('start_time') or "")[:10] for inc in incidents}),
            'date_range': self._get_date_range(incidents),
            'unique_categories': len(set(inc.get('category', 'UNKNOWN') for inc in incidents))
        }
        
    def _analyze_time_distribution(self, incidents: List[Dict]) -> Dict[str, int]:
        """Analyze incidents per hour"""
        incidents_per_hour = {f"{i:02d}": 0 for i in range(24)}
        
        for inc in incidents:
            start_time = self._parse_timestamp(inc.get('start_time', ''))
            if start_time:
                hour_key = f"{start_time.hour:02d}"
                incidents_per_hour[hour_key] += 1
                
        return incidents_per_hour
        
    def _analyze_category_frequency(self, incidents: List[Dict]) -> Dict[str, int]:
        """Count incidents per category"""
        category_count = Counter()
        for inc in incidents:
            category = inc.get('category', 'UNKNOWN')
            category_count[category] += 1
        return dict(category_count)
        
    def _analyze_average_duration(self, incidents: List[Dict]) -> Dict[str, float]:
        """Calculate average duration per category"""
        durations_by_category = defaultdict(list)
        
        for inc in incidents:
            if inc.get('end_time') and inc.get('start_time'):
                duration = self._calculate_duration_seconds(inc['start_time'], inc['end_time'])
                if duration is not None:
                    category = inc.get('category', 'UNKNOWN')
                    durations_by_category[category].append(duration)
                    
        # Calculate averages
        avg_durations = {}
        for category, durations in durations_by_category.items():
            if durations:
                avg_durations[category] = sum(durations) / len(durations)
                
        return avg_durations
        
    def _analyze_repeating_time_windows(self, incidents: List[Dict]) -> List[Dict]:
        """Detect hours with high incident frequency"""
        incidents_by_hour = defaultdict(int)
        
        for inc in incidents:
            start_time = self._parse_timestamp(inc.get('start_time', ''))
            if start_time:
                incidents_by_hour[start_time.hour] += 1
                
        # Find high-frequency hours (above average)
        if incidents_by_hour:
            avg_incidents = sum(incidents_by_hour.values()) / len(incidents_by_hour)
            high_frequency_hours = [
                {'hour': hour, 'incidents': count, 'above_average': count > avg_incidents}
                for hour, count in incidents_by_hour.items()
                if count > avg_incidents
            ]
            return sorted(high_frequency_hours, key=lambda x: x['incidents'], reverse=True)
        return []
        
    def _analyze_sequential_correlations(self, incidents: List[Dict]) -> List[Dict]:
        """Detect patterns where one category follows another within 10 minutes"""
        correlations = defaultdict(int)
        total_pairs = 0
        
        # Sort incidents by start time
        sorted_incidents = sorted(incidents, key=lambda x: x.get('start_time', ''))
        
        for i in range(len(sorted_incidents) - 1):
            current = sorted_incidents[i]
            next_inc = sorted_incidents[i + 1]
            
            current_time = self._parse_timestamp(current.get('start_time', ''))
            next_time = self._parse_timestamp(next_inc.get('start_time', ''))
            
            if current_time and next_time:
                time_diff = (next_time - current_time).total_seconds() / 60  # minutes
                
                if time_diff <= 10:  # Within 10 minutes
                    current_cat = current.get('category', 'UNKNOWN')
                    next_cat = next_inc.get('category', 'UNKNOWN')
                    correlations[f"{current_cat} → {next_cat}"] += 1
                    total_pairs += 1
                    
        # Calculate percentages
        correlation_patterns = []
        for pattern, count in correlations.items():
            if total_pairs > 0:
                percentage = (count / total_pairs) * 100
                correlation_patterns.append({
                    'pattern': pattern,
                    'occurrences': count,
                    'percentage': percentage
                })
                
        return sorted(correlation_patterns, key=lambda x: x['percentage'], reverse=True)
        
    def _analyze_length(self, incidents: List[Dict]) -> Dict[str, Dict[str, float]]:
        """Return the typical (middle) and longest length, per category and for "all".

        The average misleads here: one incident left open overnight outweighs
        thousands that lasted two seconds.
        """
        lengths = defaultdict(list)
        for inc in incidents:
            seconds = self._calculate_duration_seconds(inc.get('start_time') or "", inc.get('end_time') or "")
            if seconds is not None and seconds >= 0:
                lengths[inc.get('category', 'UNKNOWN')].append(seconds)
                lengths["all"].append(seconds)
        spread = {name: {'typical': statistics.median(values), 'longest': max(values)}
                  for name, values in lengths.items()}
        spread.setdefault("all", {'typical': None, 'longest': None})
        return spread

    def export_analysis(self) -> None:
        """Save the analysis as a JSON file."""
        path = filedialog.asksaveasfilename(
            parent=self.root, defaultextension=".json", filetypes=[("JSON files", "*.json")],
            title="Save analysis", initialfile="network_pattern_analysis.json")
        if not path:
            return
        results = self.analysis_results
        try:
            atomic_write_json(path, {
                'analysis_time': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'export_files_analyzed': self.files_read,
                'summary': results['summary'],
                'patterns': {
                    'time_distribution': results['time_distribution'],
                    'category_frequency': results['category_frequency'],
                    'average_duration_by_category': results['average_duration'],
                    'length_by_category': results['length'],
                    'high_frequency_time_windows': results['repeating_time_windows'],
                    'sequential_correlations': results['sequential_correlations']
                }
            })
        except OSError as e:
            messagebox.showerror("Save analysis", f"The file could not be saved:\n{e}", parent=self.root)
            return
        self.status_label.configure(text=f"Saved to {path}")

    # Helper methods
    @narrow_excepts(ValueError, TypeError, default=None)
    def _parse_timestamp(self, timestamp_str: str) -> datetime:
        """Parse timestamp string to datetime object.

        Returns ``None`` on malformed or non-string input (caught by the
        decorator). ``ValueError`` covers format mismatches; ``TypeError``
        covers non-string values slipping through loose JSON input.
        """
        return _moment(timestamp_str)
            
    def _calculate_duration_seconds(self, start_time: str, end_time: str) -> float:
        """Calculate duration in seconds between two timestamps"""
        start = self._parse_timestamp(start_time)
        end = self._parse_timestamp(end_time)
        if start and end:
            return (end - start).total_seconds()
        return None
        
    def _get_date_range(self, incidents: List[Dict]) -> str:
        """Get date range from incidents"""
        if not incidents:
            return "No data"
            
        timestamps = []
        for inc in incidents:
            ts = self._parse_timestamp(inc.get('start_time', ''))
            if ts:
                timestamps.append(ts)
                
        if not timestamps:
            return "No valid timestamps"
            
        min_date = min(timestamps).strftime("%Y-%m-%d")
        max_date = max(timestamps).strftime("%Y-%m-%d")
        
        if min_date == max_date:
            return min_date
        else:
            return f"{min_date} to {max_date}"


def _round_step(rough: float) -> int:
    """Return a round grid step (1, 2, 5, 10, 20, 50, ...) of at least *rough*."""
    size = 1
    while True:
        for factor in (1, 2, 5):
            if size * factor >= rough:
                return size * factor
        size *= 10


__all__ = ["NetworkPatternAnalyzer", "read_incidents"]
