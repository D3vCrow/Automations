"""
folder_size_analyzer.py

FOLDER SIZE ANALYZER PRO
- Analyzes folder sizes in any directory
- Sort by size/date/created/modified
- Visual size indicators with progress bars
- Export results to CSV/JSON
- Real-time scanning with progress updates
- Smart filtering and search capabilities
- Interactive folder navigation; folders below the last scan open at once
- Shows what grew or shrank since an earlier scan

Dependencies:
  pip install psutil
"""

import os
import sys
import time
import json
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Optional
from pathlib import Path

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import psutil

from tools._common import ui_theme as theme
from tools._common.exceptions import narrow_excepts
from tools._common.folder_history import (
    SMALLEST, Folder, FolderHistory, ScanStopped, Snapshot, Stats, measure_tree, pick,
)
from tools._common.logging import get_logger
from tools._common.paths import data_dir
from tools._common.threadsafe import BoundedDeque, safe_after

TOOL_NAME = "Folder Size Analyzer Pro"
TOOL_DESCRIPTION = "Shows which folders take the most space, and what grew."
log = get_logger(__name__)

WINDOW_WIDTH, WINDOW_HEIGHT = 1200, 800
HISTORY_PATH = data_dir() / "folder_history.db"
KEPT_LEVELS = 6  # folders this deep below a scan stay in memory and open at once
LOOSE_NAME = "(files directly in this folder)"

# =============================
# Utilities
# =============================

def format_size(bytes_size: int) -> str:
    """Format bytes into human readable format"""
    if bytes_size == 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size = float(bytes_size)
    
    while size >= 1024.0 and unit_index < len(units) - 1:
        size /= 1024.0
        unit_index += 1
    
    if unit_index == 0:
        return f"{int(size)} {units[unit_index]}"
    else:
        return f"{size:.1f} {units[unit_index]}"

def format_date(timestamp: float) -> str:
    """Format timestamp into readable date"""
    if timestamp == 0:
        return "Unknown"
    return datetime.fromtimestamp(timestamp).strftime("%Y-%m-%d %H:%M")

def format_change(change: Optional[int]) -> str:
    """Return for example "+1.2 GB", or "" when nothing worth telling changed."""
    if change is None or abs(change) < SMALLEST:
        return ""
    return f"{'+' if change > 0 else '-'}{format_size(abs(change))}"

@narrow_excepts(
    OSError,
    PermissionError,
    default={'total': 0, 'used': 0, 'free': 0},
)
def get_drive_info(path: str) -> Dict[str, int]:
    """Get drive information (total, used, free space).

    Returns a zeroed dict on missing path or permission denied (caught by
    the decorator). ``psutil.disk_usage`` raises ``OSError`` for invalid
    paths and ``PermissionError`` for protected mount points.
    """
    stat = psutil.disk_usage(path)
    return {
        'total': stat.total,
        'used': stat.used,
        'free': stat.free,
    }

# =============================
# Data Models
# =============================

class FolderInfo:
    def __init__(self, path: str):
        self.path = path
        self.name = os.path.basename(path)
        self.size = 0
        self.file_count = 0
        self.created_time = 0
        self.modified_time = 0
        self.accessed_time = 0
        self.size_percentage = 0.0
        self.change: Optional[int] = None  # bytes since the scan it is compared with

    def set_stats(self, stats: Stats) -> None:
        """Take over what a scan counted."""
        self.size, self.file_count = stats.size, stats.files
        self.created_time = stats.created if stats.files else 0
        self.modified_time, self.accessed_time = stats.modified, stats.accessed

    def __lt__(self, other):
        # For sorting, this will be overridden by sort key
        return True

# =============================
# Main Application
# =============================

class FolderSizeAnalyzerApp(ctk.CTkFrame):
    def __init__(self, parent):
        super().__init__(parent, corner_radius=10)
        self.parent = parent
        parent.title("Folder Size Analyzer Pro")
        parent.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        parent.minsize(900, 500)
        
        # Data — BoundedDeque keeps a fixed upper bound and allows thread-safe
        # snapshot reads from UI refresh paths.
        self.folders: BoundedDeque = BoundedDeque(maxlen=10_000)
        self.current_directory = os.path.expanduser("~")  # Start with user home
        self.sort_column = "size"
        self.sort_reverse = True  # Descending by default
        self.is_scanning = False
        self.scan_thread = None
        self._stop_scan = threading.Event()
        self.history = FolderHistory(HISTORY_PATH)
        self._measured: Dict[str, Folder] = {}  # the last scan, KEPT_LEVELS deep
        self._measured_root = ""
        self._taken = 0.0
        self._is_complete = True
        self._snapshots: Dict[str, Snapshot] = {}  # what the menu says -> the scan
        
        # UI Setup
        self._build_ui()
        self._load_initial_directory()
        
    def _build_ui(self):
        # Top toolbar
        toolbar = ctk.CTkFrame(self)
        toolbar.pack(fill="x", padx=10, pady=(10, 5))
        
        # Directory selection
        ctk.CTkLabel(toolbar, text="Folder:").pack(side="left", padx=(10, 5))
        
        self.directory_var = tk.StringVar(value=self.current_directory)
        self.directory_entry = ctk.CTkEntry(toolbar, textvariable=self.directory_var, width=340)
        self.directory_entry.pack(side="left", padx=5)
        self.directory_entry.bind("<Return>", lambda _e: self._start_scan())
        
        ctk.CTkButton(toolbar, text="Up", width=50, command=self._go_up).pack(side="left", padx=5)
        ctk.CTkButton(toolbar, text="Browse", width=80, command=self._browse_directory).pack(side="left", padx=5)
        self.scan_btn = ctk.CTkButton(toolbar, text="Scan", width=80, command=self._scan_or_stop,
                                      fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER)
        self.scan_btn.pack(side="left", padx=5)
        
        # Search box
        ctk.CTkLabel(toolbar, text="Find:").pack(side="left", padx=(20, 5))
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", self._on_search_change)
        self.search_entry = ctk.CTkEntry(toolbar, textvariable=self.search_var, width=150)
        self.search_entry.pack(side="left", padx=5)
        
        # Sort options
        ctk.CTkLabel(toolbar, text="Sort by:").pack(side="left", padx=(20, 5))
        self.sort_var = tk.StringVar(value="Size (Desc)")
        sort_menu = ctk.CTkOptionMenu(toolbar, variable=self.sort_var, 
                                    values=["Size (Desc)", "Size (Asc)", "Change (Desc)", "Change (Asc)",
                                           "Name (Asc)", "Name (Desc)", 
                                           "Modified (Desc)", "Modified (Asc)", "Created (Desc)", "Created (Asc)"],
                                    command=self._on_sort_change)
        sort_menu.pack(side="left", padx=5)
        
        # Export button
        ctk.CTkButton(toolbar, text="Export", width=80, command=self._export_results).pack(side="right", padx=10)
        
        # Progress bar
        self.progress_frame = ctk.CTkFrame(self)
        self.progress_frame.pack(fill="x", padx=10, pady=5)
        
        self.progress_label = ctk.CTkLabel(self.progress_frame, text="Ready", width=170, anchor="w")
        self.progress_label.pack(side="left", padx=10)
        
        self.progress_bar = ctk.CTkProgressBar(self.progress_frame)
        self.progress_bar.pack(side="left", fill="x", expand=True, padx=10)
        self.progress_bar.set(0)
        
        # Drive info
        self.drive_frame = ctk.CTkFrame(self)
        self.drive_frame.pack(fill="x", padx=10, pady=5)
        
        self.drive_label = ctk.CTkLabel(self.drive_frame, text="", font=ctk.CTkFont(size=12))
        self.drive_label.pack(side="left", padx=10)

        # What changed: "1.2 GB more, 300 MB less since [an earlier scan]"
        self.compare_menu = ctk.CTkOptionMenu(self.drive_frame, values=[""], width=170, height=26,
                                              fg_color=theme.CONTROL, button_color=theme.CONTROL,
                                              button_hover_color=theme.CONTROL_HOVER, command=self._compare_with)
        self.compare_label = ctk.CTkLabel(self.drive_frame, text="", font=ctk.CTkFont(size=12))
        self.compare_label.pack(side="right", padx=(10, 0))
        
        # Main content - Treeview
        tree_frame = ctk.CTkFrame(self)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Configure treeview style
        theme.apply_dark_treeview_style(self)
        
        # Create treeview with columns
        columns = ("name", "size", "change", "files", "size_percentage", "created", "modified", "accessed")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=5)
        
        # Configure columns
        self.tree.heading("name", text="Folder", anchor="w")
        self.tree.heading("size", text="Size", anchor="e")
        self.tree.heading("change", text="Change", anchor="e")
        self.tree.heading("files", text="Files", anchor="e")
        self.tree.heading("size_percentage", text="% of total", anchor="e")
        self.tree.heading("created", text="Oldest file")
        self.tree.heading("modified", text="Last change")
        self.tree.heading("accessed", text="Last opened")
        for column, name in (("name", "Name"), ("size", "Size"), ("size_percentage", "Size"), ("change", "Change"),
                             ("created", "Created"), ("modified", "Modified")):
            self.tree.heading(column, command=lambda n=name: self._sort_by_title(n))
        
        # Configure column widths; numbers line up on the right
        self.tree.column("name", width=300, stretch=True)
        self.tree.column("size", width=120, stretch=False, anchor="e")
        self.tree.column("change", width=110, stretch=False, anchor="e")
        self.tree.column("files", width=90, stretch=False, anchor="e")
        self.tree.column("size_percentage", width=100, stretch=False, anchor="e")
        self.tree.column("created", width=150, stretch=False, anchor="center")
        self.tree.column("modified", width=150, stretch=False, anchor="center")
        self.tree.column("accessed", width=150, stretch=False, anchor="center")
        
        # Add scrollbars
        v_scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        h_scrollbar = ttk.Scrollbar(tree_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=v_scrollbar.set, xscrollcommand=h_scrollbar.set)
        
        # Pack treeview and scrollbars
        self.tree.grid(row=0, column=0, sticky="nsew")
        v_scrollbar.grid(row=0, column=1, sticky="ns")
        h_scrollbar.grid(row=1, column=0, sticky="ew")
        
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        
        # Status bar
        self.status_frame = ctk.CTkFrame(self)
        self.status_frame.pack(fill="x", padx=10, pady=(0, 10))
        
        self.status_label = ctk.CTkLabel(self.status_frame, text="Double-click a folder to look inside it", font=ctk.CTkFont(size=12))
        self.status_label.pack(side="left", padx=10)
        
        # Bind double-click to open folder
        self.tree.bind("<Double-1>", self._on_double_click)
        
        self.pack(fill="both", expand=True)
        
    def _load_initial_directory(self):
        """Load initial directory"""
        self._start_scan()
        
    def _browse_directory(self):
        """Browse for directory"""
        directory = filedialog.askdirectory(initialdir=self.current_directory)
        if directory:
            self._open_folder(directory)

    def _go_up(self):
        """Show the folder that holds the current one"""
        parent = os.path.dirname(self.current_directory)
        if parent != self.current_directory:
            self._open_folder(parent)

    def _open_folder(self, directory: str) -> None:
        """Show another folder: from the last scan when it knows it, else with a new scan.

        A scan that still runs ends first.
        """
        self.directory_var.set(directory)
        if not self.is_scanning and self._is_measured(os.path.abspath(directory)):
            self.current_directory = os.path.abspath(directory)
            self._update_drive_info()
            self._show_measured()
            return
        self._stop_scan.set()
        self._start_scan()
            
    def _on_search_change(self, *args):
        """Handle search change"""
        self._refresh_tree()
        
    def _on_sort_change(self, *args):
        """Handle sort change"""
        sort_text = self.sort_var.get()
        
        # Parse sort option
        if "Size" in sort_text:
            self.sort_column = "size"
        elif "Change" in sort_text:
            self.sort_column = "change"
        elif "Name" in sort_text:
            self.sort_column = "name"
        elif "Modified" in sort_text:
            self.sort_column = "modified_time"
        elif "Created" in sort_text:
            self.sort_column = "created_time"
        else:
            self.sort_column = "size"
            
        self.sort_reverse = "Desc" in sort_text

        self._sort_folders()
        self._refresh_tree()

    def _sort_by_title(self, name: str) -> None:
        """A click on a column title sorts by it; a second click turns it around."""
        first, second = (" (Asc)", " (Desc)") if name == "Name" else (" (Desc)", " (Asc)")
        self.sort_var.set(name + (second if self.sort_var.get() == name + first else first))
        self._on_sort_change()
        
    def _scan_or_stop(self):
        """The Scan button; it says Stop while a scan runs."""
        if self.is_scanning:
            self._stop_scan.set()
            self.progress_label.configure(text="Stopping...")
        else:
            self._start_scan()

    def _start_scan(self):
        """Scan the folder that stands in the box, typed or chosen"""
        if self.is_scanning:
            if self._stop_scan.is_set():
                self.after(50, self._start_scan)
            return

        directory = self.directory_var.get().strip().strip('"')
        if not os.path.isdir(directory):
            messagebox.showerror("Folder not found", f"There is no folder at:\n{directory}", parent=self)
            return

        self.current_directory = os.path.abspath(directory)
        self.directory_var.set(self.current_directory)
        self._update_drive_info()
        self._stop_scan.clear()
        self.is_scanning = True
        self.scan_btn.configure(text="Stop", fg_color=theme.CONTROL, hover_color=theme.CONTROL_HOVER)
        self.progress_bar.set(0)
        self.progress_label.configure(text="Scanning...")
        self.status_label.configure(text="Scanning folders...")
        
        # Start scan in background thread
        self.scan_thread = threading.Thread(target=self._scan_directory, daemon=True)
        self.scan_thread.start()
        
    def _scan_directory(self):
        """Measure the current folder in a background thread, and remember the result."""
        root = self.current_directory
        try:
            tops = sum(entry.is_dir(follow_symlinks=False) for entry in os.scandir(root))
            started = 0

            def on_top_folder(_path: str) -> None:
                nonlocal started
                started += 1
                share, words = started / max(1, tops), f"Scanning... {started}/{tops} folders"
                safe_after(self, 0, lambda: self.progress_bar.set(share))
                safe_after(self, 0, lambda: self.progress_label.configure(text=words))

            try:
                measured, is_complete = measure_tree(root, self._stop_scan, on_top_folder), True
            except ScanStopped as stopped:
                measured, is_complete = stopped.args[0], False
            taken = time.time()
            if is_complete:
                self.history.add(root, measured, taken)
            depth = root.rstrip(os.sep).count(os.sep) + KEPT_LEVELS
            kept = {path: folder for path, folder in measured.items() if path.rstrip(os.sep).count(os.sep) <= depth}
            safe_after(self, 0, lambda: self._after_scan(kept, taken, is_complete))

        except (OSError, PermissionError, TypeError) as e:
            safe_after(self, 0, lambda: self._after_scan({}, time.time(), True))
            safe_after(self, 0, lambda err=e: messagebox.showerror("Scan Error", f"Error scanning directory:\n{str(err)}"))

    def _after_scan(self, measured: Dict[str, Folder], taken: float, is_complete: bool) -> None:
        """Called after a scan ends (always on the Tk main thread via self.after)."""
        self.is_scanning = False
        self.scan_btn.configure(text="Scan", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER)
        if is_complete:
            self.progress_bar.set(1.0)
        self.progress_label.configure(text="Scan complete" if is_complete else "Stopped")
        self._measured, self._measured_root, self._taken, self._is_complete = \
            measured, self.current_directory, taken, is_complete
        self._show_measured()

    def _is_measured(self, directory: str) -> bool:
        """Return True when the last scan knows everything directly in *directory*."""
        below = directory.rstrip(os.sep).count(os.sep) - self._measured_root.rstrip(os.sep).count(os.sep)
        return directory in self._measured and below < KEPT_LEVELS

    def _show_measured(self) -> None:
        """Show the current folder with the numbers of the last scan."""
        directory = self.current_directory
        rows: List[FolderInfo] = []
        folder = self._measured.get(directory)
        if folder is not None:
            if folder.loose.files:
                loose = FolderInfo(directory)
                loose.name = LOOSE_NAME
                loose.set_stats(folder.loose)
                rows.append(loose)
            for path, inside in self._measured.items():
                if path != directory and os.path.dirname(path) == directory:
                    row = FolderInfo(path)
                    row.set_stats(inside.total)
                    rows.append(row)
        total_size = sum(row.size for row in rows)
        for row in rows:
            row.size_percentage = 100 * row.size / total_size if total_size else 0.0
        self.folders.clear()
        self.folders.extend(rows)

        found = f"{len(rows)} rows, {sum(row.file_count for row in rows):,} files, {format_size(total_size)} in total"
        if directory != self._measured_root:
            found += f". Measured at {datetime.fromtimestamp(self._taken):%H:%M}; press Scan to measure again"
        elif not self._is_complete:
            found = f"Stopped early, so the list is not complete: {found}"
        self.status_label.configure(text=found)
        self._offer_comparisons()

    # ---------- What changed ----------

    def _offer_comparisons(self) -> None:
        """Fill the menu with the earlier scans of this folder, and use the best one."""
        self._snapshots = {}
        found = self.history.snapshots(self.current_directory, before=self._taken)
        for snapshot in found:
            self._snapshots.setdefault(snapshot.words(), snapshot)
        best = pick(found, self._taken)
        if best is None:
            self.compare_menu.pack_forget()
            self.compare_label.configure(text="No earlier scan of this folder. The next one shows what changed.")
            self._sort_folders()
            self._refresh_tree()
            return
        self.compare_menu.configure(values=list(self._snapshots))
        self.compare_menu.set(best.words())
        self.compare_menu.pack(side="right", padx=(5, 10), pady=4, before=self.compare_label)
        self._compare_with(best.words())

    def _compare_with(self, words: str) -> None:
        """Show how every row changed since the scan with this name."""
        before = self.history.sizes(self._snapshots[words].id, self.current_directory)
        rows = self.folders.snapshot()
        grew = shrank = 0
        for row in rows:
            row.change = row.size - before.pop("" if row.name == LOOSE_NAME else os.path.normcase(row.name), 0)
            if abs(row.change) >= SMALLEST:
                grew += max(0, row.change)
                shrank -= min(0, row.change)
        before.pop("", None)
        gone = sorted(before.items(), key=lambda item: -item[1])  # what is left has no row any more
        shrank += sum(size for _name, size in gone)
        text = ", ".join(f"{format_size(size)} {word}" for size, word in ((grew, "more"), (shrank, "less")) if size)
        if gone:
            text += f" (gone: {', '.join(name for name, _size in gone[:3])}{' ...' if len(gone) > 3 else ''})"
        self.compare_label.configure(text=f"{text} since" if grew or shrank else "Nothing changed since")
        self._sort_folders()
        self._refresh_tree()

    def _sorted_copy(self, folders: List[FolderInfo]) -> List[FolderInfo]:
        """Return *folders* sorted by the current column/direction.

        Args:
            folders: Unsorted list of FolderInfo objects.

        Returns:
            New sorted list (original is not mutated).
        """
        reverse = self.sort_reverse
        if self.sort_column == "size":
            return sorted(folders, key=lambda f: f.size, reverse=reverse)
        if self.sort_column == "change":
            return sorted(folders, key=lambda f: f.change or 0, reverse=reverse)
        if self.sort_column == "name":
            return sorted(folders, key=lambda f: f.name.lower(), reverse=reverse)
        if self.sort_column == "modified_time":
            return sorted(folders, key=lambda f: f.modified_time, reverse=reverse)
        if self.sort_column == "created_time":
            return sorted(folders, key=lambda f: f.created_time, reverse=reverse)
        return folders[:]

    def _sort_folders(self):
        """Re-sort the deque in-place (main thread only)."""
        snap = list(self.folders.snapshot())
        snap = self._sorted_copy(snap)
        self.folders.clear()
        self.folders.extend(snap)
            
    def _refresh_tree(self):
        """Refresh tree view"""
        # Clear existing items
        for item in self.tree.get_children():
            self.tree.delete(item)
            
        # Get search filter
        search_term = self.search_var.get().lower()
        
        # Snapshot once so the iteration is not affected by concurrent writes.
        for folder in self.folders.snapshot():
            # Apply search filter
            if search_term and search_term not in folder.name.lower():
                continue
                
            # Format values
            size_str = format_size(folder.size)
            percentage_str = f"{folder.size_percentage:.1f}%"
            created_str = format_date(folder.created_time)
            modified_str = format_date(folder.modified_time)
            accessed_str = format_date(folder.accessed_time)
            
            # Determine color based on size
            size_color = theme.TEXT
            if folder.size > 1024*1024*1024:  # > 1GB
                size_color = theme.BAD  # Red
            elif folder.size > 1024*1024*100:  # > 100MB
                size_color = theme.WARN  # Yellow
            elif folder.size > 1024*1024*10:  # > 10MB
                size_color = theme.GOOD  # Green
                
            # Insert item
            item = self.tree.insert("", "end", values=(
                folder.name,
                size_str,
                format_change(folder.change),
                folder.file_count,
                percentage_str,
                created_str,
                modified_str,
                accessed_str
            ))
            
            # Tag with color
            if folder.size > 0:
                self.tree.item(item, tags=(size_color,))
                
        # Configure tag colors
        self.tree.tag_configure(theme.BAD, foreground=theme.BAD)
        self.tree.tag_configure(theme.WARN, foreground=theme.WARN)
        self.tree.tag_configure(theme.GOOD, foreground=theme.GOOD)
        
        
    def _update_drive_info(self):
        """Update drive information"""
        drive_info = get_drive_info(self.current_directory)
        if drive_info['total'] > 0:
            used_percent = (drive_info['used'] / drive_info['total']) * 100
            drive_text = f"Drive: {format_size(drive_info['used'])} used of {format_size(drive_info['total'])} ({used_percent:.1f}%) - {format_size(drive_info['free'])} free"
            self.drive_label.configure(text=drive_text)
        else:
            self.drive_label.configure(text="Drive information unavailable")
            
    def _on_double_click(self, event):
        """Handle double-click on folder"""
        selection = self.tree.selection()
        if not selection:
            return
            
        item = selection[0]
        folder_name = self.tree.item(item, "values")[0]
        folder_path = os.path.join(self.current_directory, folder_name)
        
        if os.path.isdir(folder_path):
            self._open_folder(folder_path)
            
    def _export_results(self):
        """Export results to file"""
        if not self.folders:
            messagebox.showinfo("Export", "No data to export")
            return
            
        # Ask for file type
        file_types = [
            ("CSV files", "*.csv"),
            ("JSON files", "*.json"),
            ("All files", "*.*")
        ]
        
        file_path = filedialog.asksaveasfilename(
            title="Export Results",
            defaultextension=".csv",
            filetypes=file_types,
            initialdir=os.path.expanduser("~")
        )
        
        if not file_path:
            return
            
        try:
            if file_path.endswith('.json'):
                self._export_json(file_path)
            else:
                self._export_csv(file_path)
                
            messagebox.showinfo("Export Successful", f"Results exported to:\n{file_path}")

        except (OSError, TypeError, ValueError) as e:
            messagebox.showerror("Export Error", f"Error exporting results:\n{str(e)}")
            
    def _export_csv(self, file_path: str):
        """Export to CSV"""
        import csv
        snap = self.folders.snapshot()
        with open(file_path, 'w', newline='', encoding='utf-8') as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(['Folder Name', 'Size (Bytes)', 'Size (Formatted)', 'File Count',
                             'Size Percentage', 'Created', 'Modified', 'Accessed', 'Full Path', 'Change (Bytes)'])
            for folder in snap:
                writer.writerow([
                    folder.name,
                    folder.size,
                    format_size(folder.size),
                    folder.file_count,
                    f"{folder.size_percentage:.2f}%",
                    format_date(folder.created_time),
                    format_date(folder.modified_time),
                    format_date(folder.accessed_time),
                    folder.path,
                    "" if folder.change is None else folder.change
                ])

    def _export_json(self, file_path: str):
        """Export to JSON"""
        snap = self.folders.snapshot()
        data = {
            'scan_directory': self.current_directory,
            'scan_time': datetime.now().isoformat(),
            'total_folders': len(snap),
            'total_size': sum(f.size for f in snap),
            'total_files': sum(f.file_count for f in snap),
            'folders': []
        }

        for folder in snap:
            folder_data = {
                'name': folder.name,
                'path': folder.path,
                'size_bytes': folder.size,
                'size_formatted': format_size(folder.size),
                'change_bytes': folder.change,
                'file_count': folder.file_count,
                'size_percentage': folder.size_percentage,
                'created_time': folder.created_time,
                'modified_time': folder.modified_time,
                'accessed_time': folder.accessed_time,
                'created_formatted': format_date(folder.created_time),
                'modified_formatted': format_date(folder.modified_time),
                'accessed_formatted': format_date(folder.accessed_time)
            }
            data['folders'].append(folder_data)
            
        with open(file_path, 'w', encoding='utf-8') as jsonfile:
            json.dump(data, jsonfile, indent=2, ensure_ascii=False)

# =============================
# Entry Point
# =============================

def run_tool():
    """Tool entry point"""
    try:
        if tk._default_root is None:
            root = ctk.CTk()
        else:
            root = ctk.CTkToplevel()
            
        app = FolderSizeAnalyzerApp(root)
        root.protocol("WM_DELETE_WINDOW", lambda: root.destroy())
        
        # Center window on screen. The window's own size is not known yet here.
        root.update_idletasks()
        width, height = WINDOW_WIDTH, WINDOW_HEIGHT
        x = (root.winfo_screenwidth() // 2) - (width // 2)
        y = (root.winfo_screenheight() // 2) - (height // 2)
        root.geometry(f"{width}x{height}+{x}+{y}")
        
        # Bring to front
        root.lift()
        root.focus_force()
        root.attributes("-topmost", True)
        root.after(250, lambda: root.attributes("-topmost", False))

    except Exception as e:  # noqa: BLE001 - boundary: surface any startup fault to UI
        log.exception("Folder Size Analyzer Pro startup failed")
        messagebox.showerror("Folder Size Analyzer Pro", f"Startup error:\n{e}")

if __name__ == "__main__":
    run_tool()
