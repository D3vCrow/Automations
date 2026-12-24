"""
folder_size_analyzer.py

FOLDER SIZE ANALYZER PRO
- Analyzes folder sizes in any directory
- Sort by size/date/created/modified
- Visual size indicators with progress bars
- Export results to CSV/JSON
- Real-time scanning with progress updates
- Smart filtering and search capabilities
- Interactive folder navigation

Dependencies:
  pip install psutil
"""

import os
import sys
import time
import json
import threading
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
from pathlib import Path

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import customtkinter as ctk
import psutil

from tools._common import ui_theme as theme
from tools._common.exceptions import narrow_excepts
from tools._common.fast_walk import walk_files
from tools._common.logging import get_logger
from tools._common.threadsafe import BoundedDeque, safe_after

TOOL_NAME = "Folder Size Analyzer Pro"
TOOL_DESCRIPTION = "Shows which folders take the most space on a drive."
log = get_logger(__name__)

WINDOW_WIDTH, WINDOW_HEIGHT = 1200, 800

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

class ScanStopped(Exception):
    """The user pressed Stop."""

def get_folder_size(
    folder_path: str,
    progress_callback=None,
    stop: Optional[threading.Event] = None,
) -> Tuple[int, int, float, float, float]:
    """
    Calculate folder size and statistics (see ``_common.fast_walk``).

    Args:
        folder_path: The folder to measure, with everything below it.
        progress_callback: Called with the file count after every 100 files.
        stop: Ends the count early when set.

    Returns:
        (total_size, file_count, created_time, modified_time, accessed_time)

    Raises:
        ScanStopped: *stop* was set.
    """
    total_size = 0
    file_count = 0
    created_time = float('inf')
    modified_time = 0
    accessed_time = 0

    for _entry, st in walk_files(folder_path):
        if stop is not None and stop.is_set():
            raise ScanStopped
        total_size += st.st_size
        file_count += 1

        created_time = min(created_time, st.st_ctime)
        modified_time = max(modified_time, st.st_mtime)
        accessed_time = max(accessed_time, st.st_atime)

        if progress_callback and file_count % 100 == 0:
            progress_callback(file_count)

    if created_time == float('inf'):
        created_time = 0

    return total_size, file_count, created_time, modified_time, accessed_time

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

    def set_stats(self, stats: Tuple[int, int, float, float, float]) -> None:
        """Take over the result of :func:`get_folder_size`."""
        (self.size, self.file_count, self.created_time,
         self.modified_time, self.accessed_time) = stats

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
                                    values=["Size (Desc)", "Size (Asc)", "Name (Asc)", "Name (Desc)", 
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
        
        # Main content - Treeview
        tree_frame = ctk.CTkFrame(self)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=10)
        
        # Configure treeview style
        theme.apply_dark_treeview_style(self)
        
        # Create treeview with columns
        columns = ("name", "size", "files", "size_percentage", "created", "modified", "accessed")
        self.tree = ttk.Treeview(tree_frame, columns=columns, show="headings", height=5)
        
        # Configure columns
        self.tree.heading("name", text="Folder", anchor="w")
        self.tree.heading("size", text="Size", anchor="e")
        self.tree.heading("files", text="Files", anchor="e")
        self.tree.heading("size_percentage", text="% of total", anchor="e")
        self.tree.heading("created", text="Oldest file")
        self.tree.heading("modified", text="Last change")
        self.tree.heading("accessed", text="Last opened")
        for column, name in (("name", "Name"), ("size", "Size"), ("size_percentage", "Size"),
                             ("created", "Created"), ("modified", "Modified")):
            self.tree.heading(column, command=lambda n=name: self._sort_by_title(n))
        
        # Configure column widths; numbers line up on the right
        self.tree.column("name", width=300, stretch=True)
        self.tree.column("size", width=120, stretch=False, anchor="e")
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
        """Scan another folder; a scan that still runs ends first."""
        self.directory_var.set(directory)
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
        """Scan directory in background thread"""
        try:
            # Every folder counts, also ".cache" and the like: they can be huge.
            folder_paths = []
            loose = FolderInfo(self.current_directory)
            loose.name = "(files directly in this folder)"
            stats = [0, 0, float("inf"), 0.0, 0.0]
            for entry in os.scandir(self.current_directory):
                if entry.is_dir(follow_symlinks=False):
                    folder_paths.append(entry.path)
                elif entry.is_file(follow_symlinks=False):
                    st = entry.stat(follow_symlinks=False)
                    stats = [stats[0] + st.st_size, stats[1] + 1, min(stats[2], st.st_ctime),
                             max(stats[3], st.st_mtime), max(stats[4], st.st_atime)]
                
            # Calculate total size for percentage calculations
            folder_data = []
            if stats[1]:
                loose.set_stats(tuple(stats))
                folder_data.append(loose)
            total_size = loose.size
            
            for i, folder_path in enumerate(folder_paths):
                try:
                    folder_info = FolderInfo(folder_path)
                    folder_info.set_stats(get_folder_size(folder_path, stop=self._stop_scan))
                    folder_data.append(folder_info)
                    total_size += folder_info.size
                    
                    # Update progress on the main thread
                    progress = (i + 1) / len(folder_paths)
                    label_text = f"Scanning... {i+1}/{len(folder_paths)} folders"
                    safe_after(self, 0, lambda p=progress: self.progress_bar.set(p))
                    safe_after(self, 0, lambda t=label_text: self.progress_label.configure(text=t))
                    
                except ScanStopped:
                    break
                except (OSError, PermissionError):
                    continue
                    
            # Calculate percentages
            for folder in folder_data:
                if total_size > 0:
                    folder.size_percentage = (folder.size / total_size) * 100
                    
            safe_after(self, 0, lambda data=folder_data: self._after_scan(data))

        except (OSError, PermissionError, TypeError) as e:
            safe_after(self, 0, lambda: self._after_scan([]))
            safe_after(self, 0, lambda err=e: messagebox.showerror("Scan Error", f"Error scanning directory:\n{str(err)}"))
            
    def _after_scan(self, folders: List[FolderInfo]):
        """Called after scan completes (always on the Tk main thread via self.after)."""
        # Rebuild deque from the sorted result so _refresh_tree always reads a
        # consistent snapshot even if a trace callback fires mid-iteration.
        self.folders.clear()
        self.is_scanning = False
        stopped = self._stop_scan.is_set()
        self.scan_btn.configure(text="Scan", fg_color=theme.ACCENT, hover_color=theme.ACCENT_HOVER)
        if not stopped:
            self.progress_bar.set(1.0)
        self.progress_label.configure(text="Stopped" if stopped else "Scan complete")

        # Sort locally, then populate deque
        sorted_folders = self._sorted_copy(folders)
        self.folders.extend(sorted_folders)

        self._refresh_tree()

        total_size = sum(f.size for f in folders)
        total_files = sum(f.file_count for f in folders)
        found = f"{len(folders)} rows, {total_files:,} files, {format_size(total_size)} in total"
        self.status_label.configure(
            text=f"Stopped early, so the list is not complete: {found}" if stopped else found)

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
                             'Size Percentage', 'Created', 'Modified', 'Accessed', 'Full Path'])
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
                    folder.path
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
