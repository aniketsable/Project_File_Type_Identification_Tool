import os
import sys
import logging
import threading
import queue
import csv
import json
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from functools import partial
from pathlib import Path
from typing import List, Dict, Optional, Tuple

import magic  # python-magic
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

# ---------------------------
# Constants and Configurations
# ---------------------------

LOG_FILE = "scan_log.txt"
MAX_WORKERS = 8  # Number of threads for folder scanning

# Suspicious file signatures (simplified examples)
# Key: suspicious type, Value: list of suspicious mime substrings or magic substrings
SUSPICIOUS_SIGNATURES = {
    "executable disguised as image": ["executable", "PE32", "MS-DOS", "application/x-dosexec"],
    "script disguised as image": ["script", "python", "javascript", "perl", "shell script"],
}

# ---------------------------
# Logging Setup
# ---------------------------

logger = logging.getLogger("FileTypeIDTool")
logger.setLevel(logging.DEBUG)
formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')

file_handler = logging.FileHandler(LOG_FILE, encoding='utf-8')
file_handler.setLevel(logging.INFO)
file_handler.setFormatter(formatter)
logger.addHandler(file_handler)

console_handler = logging.StreamHandler()
console_handler.setLevel(logging.ERROR)
console_handler.setFormatter(formatter)
logger.addHandler(console_handler)

# ---------------------------
# Utility Functions
# ---------------------------

def get_file_extension(filepath: str) -> str:
    """Return the lowercase file extension without dot."""
    return Path(filepath).suffix.lower().lstrip('.')

def detect_file_type(filepath: Optional[str] = None, raw_bytes: Optional[bytes] = None) -> str:
    """
    Detect file type using python-magic.
    Provide either filepath or raw_bytes.
    Returns a string describing the detected file type.
    """
    try:
        ms = magic.Magic(mime=False)  # Use descriptive type, not just mime
        if filepath:
            filetype = ms.from_file(filepath)
        elif raw_bytes:
            filetype = ms.from_buffer(raw_bytes)
        else:
            raise ValueError("Either filepath or raw_bytes must be provided.")
        return filetype
    except Exception as e:
        logger.error(f"Error detecting file type: {e}")
        return "Unknown"

def is_suspicious(filetype_str: str) -> Optional[str]:
    """
    Check if the detected file type string matches any suspicious signatures.
    Returns the suspicious category string or None if clean.
    """
    lowered = filetype_str.lower()
    for category, signatures in SUSPICIOUS_SIGNATURES.items():
        for sig in signatures:
            if sig in lowered:
                return category
    return None

def compare_extension_vs_type(extension: str, detected_type: str) -> bool:
    """
    Compare file extension with detected type.
    Returns True if they match or are consistent, False if mismatch.
    This is heuristic and simplified.
    """
    extension = extension.lower()
    detected_type = detected_type.lower()

    # Common mappings (simplified)
    ext_type_map = {
        'jpg': ['jpeg', 'jpg', 'jfif'],
        'jpeg': ['jpeg', 'jpg', 'jfif'],
        'png': ['png'],
        'gif': ['gif'],
        'pdf': ['pdf'],
        'exe': ['executable', 'pe32', 'ms-dos'],
        'dll': ['executable', 'pe32', 'ms-dos'],
        'txt': ['ascii text', 'text'],
        'py': ['python script', 'python'],
        'js': ['javascript'],
        'html': ['html'],
        'zip': ['zip archive'],
        'rar': ['rar archive'],
        '7z': ['7-zip archive'],
        'mp3': ['mp3 audio'],
        'wav': ['wav audio'],
        'mp4': ['mp4', 'iso media'],
        'avi': ['avi'],
        'mkv': ['matroska'],
        # Add more mappings as needed
    }

    if extension == '':
        # No extension, consider mismatch if detected type is known
        return False

    if extension in ext_type_map:
        for keyword in ext_type_map[extension]:
            if keyword in detected_type:
                return True
        return False
    else:
        # Unknown extension, fallback to checking if extension appears in detected type
        return extension in detected_type

def safe_path_str(path: str) -> str:
    """Return a safe string representation of a path for logging/display."""
    try:
        return str(path)
    except Exception:
        return repr(path)

# ---------------------------
# Data Classes
# ---------------------------

class ScanResult:
    """
    Data class to hold scan result for a single file.
    """
    def __init__(self, filepath: str, extension: str, detected_type: str,
                 status: str, suspicious: Optional[str] = None):
        self.filepath = filepath
        self.extension = extension
        self.detected_type = detected_type
        self.status = status  # "OK" or "Mismatch"
        self.suspicious = suspicious  # None or suspicious category string

    def to_dict(self) -> Dict:
        return {
            "File Path": self.filepath,
            "Extension": self.extension,
            "Detected Type": self.detected_type,
            "Status": self.status,
            "Suspicious": self.suspicious or ""
        }

# ---------------------------
# Scanner Class
# ---------------------------

class FileTypeScanner:
    """
    Scanner class to handle file type detection and folder scanning.
    """

    def __init__(self):
        self.results: List[ScanResult] = []
        self.lock = threading.Lock()

    def scan_file(self, filepath: str) -> ScanResult:
        """
        Scan a single file and return ScanResult.
        """
        try:
            extension = get_file_extension(filepath)
            detected_type = detect_file_type(filepath=filepath)
            suspicious = is_suspicious(detected_type)
            match = compare_extension_vs_type(extension, detected_type)
            status = "OK" if match else "Mismatch"

            result = ScanResult(filepath, extension, detected_type, status, suspicious)

            # Log the scan
            log_msg = (f"Scanned: {filepath} | Extension: {extension} | "
                       f"Detected: {detected_type} | Status: {status}")
            if suspicious:
                log_msg += f" | WARNING: Suspicious file detected ({suspicious})"
                logger.warning(log_msg)
            else:
                logger.info(log_msg)

            return result
        except Exception as e:
            logger.error(f"Error scanning file {filepath}: {e}\n{traceback.format_exc()}")
            return ScanResult(filepath, "", "Error", "Error")

    def scan_folder(self, folder_path: str, progress_callback=None) -> List[ScanResult]:
        """
        Recursively scan all files in folder_path using multithreading.
        progress_callback: function accepting (scanned_count, total_count) for UI updates.
        Returns list of ScanResult.
        """
        all_files = []
        for root, _, files in os.walk(folder_path):
            for f in files:
                full_path = os.path.join(root, f)
                all_files.append(full_path)

        total_files = len(all_files)
        if total_files == 0:
            return []

        results = []
        scanned_count = 0

        with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
            future_to_file = {executor.submit(self.scan_file, f): f for f in all_files}

            for future in as_completed(future_to_file):
                res = future.result()
                results.append(res)
                scanned_count += 1
                if progress_callback:
                    progress_callback(scanned_count, total_files)

        # Sort results by filepath for consistent display
        results.sort(key=lambda r: r.filepath)
        self.results = results
        return results

# ---------------------------
# GUI Class
# ---------------------------

class FileTypeIDToolGUI(tk.Tk):
    """
    Main GUI application class.
    """

    def __init__(self):
        super().__init__()
        self.title("File Type Identification Tool")
        self.geometry("900x600")
        self.minsize(800, 500)

        self.scanner = FileTypeScanner()
        self.results: List[ScanResult] = []

        self._create_widgets()
        self._layout_widgets()

    def _create_widgets(self):
        # Title label
        self.label_title = ttk.Label(self, text="File Type Identification Tool",
                                     font=("Arial", 18, "bold"))

        # Buttons frame
        self.frame_buttons = ttk.Frame(self)
        self.btn_select_file = ttk.Button(self.frame_buttons, text="Select File",
                                          command=self.select_file)
        self.btn_select_folder = ttk.Button(self.frame_buttons, text="Select Folder",
                                            command=self.select_folder)
        self.btn_export = ttk.Button(self.frame_buttons, text="Export Results",
                                     command=self.export_results, state=tk.DISABLED)

        # Single file detection result
        self.label_single_result = ttk.Label(self, text="Detected Type: ", font=("Arial", 12))
        self.text_single_result = tk.Text(self, height=2, width=80, state=tk.DISABLED)

        # Results table for folder scan
        self.frame_table = ttk.Frame(self)
        self.tree = ttk.Treeview(self.frame_table, columns=("filepath", "extension", "detected", "status", "suspicious"),
                                 show="headings", selectmode="browse")
        self.tree.heading("filepath", text="File Path")
        self.tree.heading("extension", text="Extension")
        self.tree.heading("detected", text="Detected Type")
        self.tree.heading("status", text="Status")
        self.tree.heading("suspicious", text="Suspicious")

        self.tree.column("filepath", width=400, anchor=tk.W)
        self.tree.column("extension", width=80, anchor=tk.CENTER)
        self.tree.column("detected", width=200, anchor=tk.W)
        self.tree.column("status", width=80, anchor=tk.CENTER)
        self.tree.column("suspicious", width=150, anchor=tk.W)

        # Scrollbars for treeview
        self.scrollbar_y = ttk.Scrollbar(self.frame_table, orient=tk.VERTICAL, command=self.tree.yview)
        self.scrollbar_x = ttk.Scrollbar(self.frame_table, orient=tk.HORIZONTAL, command=self.tree.xview)
        self.tree.configure(yscrollcommand=self.scrollbar_y.set, xscrollcommand=self.scrollbar_x.set)

        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("Ready")
        self.status_bar = ttk.Label(self, textvariable=self.status_var, relief=tk.SUNKEN, anchor=tk.W)

    def _layout_widgets(self):
        self.label_title.pack(pady=10)

        self.frame_buttons.pack(pady=5)
        self.btn_select_file.pack(side=tk.LEFT, padx=5)
        self.btn_select_folder.pack(side=tk.LEFT, padx=5)
        self.btn_export.pack(side=tk.LEFT, padx=5)

        self.label_single_result.pack(pady=(10, 0))
        self.text_single_result.pack(pady=(0, 10))

        self.frame_table.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.scrollbar_y.pack(side=tk.LEFT, fill=tk.Y)
        self.scrollbar_x.pack(side=tk.BOTTOM, fill=tk.X)

        self.status_bar.pack(side=tk.BOTTOM, fill=tk.X)

    def select_file(self):
        """Handle single file selection and detection."""
        filepath = filedialog.askopenfilename(title="Select a file")
        if not filepath:
            return

        self.status_var.set(f"Scanning file: {filepath}")
        self.update_idletasks()

        # Clear previous single file result
        self.text_single_result.config(state=tk.NORMAL)
        self.text_single_result.delete("1.0", tk.END)

        try:
            detected_type = detect_file_type(filepath=filepath)
            extension = get_file_extension(filepath)
            suspicious = is_suspicious(detected_type)
            match = compare_extension_vs_type(extension, detected_type)
            status = "OK" if match else "Mismatch"

            result_text = (f"File: {filepath}\n"
                           f"Extension: {extension}\n"
                           f"Detected Type: {detected_type}\n"
                           f"Status: {status}")
            if suspicious:
                result_text += f"\nWARNING: Suspicious file detected ({suspicious})"
                messagebox.showwarning("Suspicious File Detected",
                                       f"The file appears suspicious:\n{filepath}\n\nReason: {suspicious}")

            self.text_single_result.insert(tk.END, result_text)
            self.text_single_result.config(state=tk.DISABLED)

            # Log the scan
            log_msg = (f"Single file scanned: {filepath} | Extension: {extension} | "
                       f"Detected: {detected_type} | Status: {status}")
            if suspicious:
                logger.warning(log_msg + f" | WARNING: Suspicious file detected ({suspicious})")
            else:
                logger.info(log_msg)

            self.status_var.set("File scan completed.")
        except Exception as e:
            logger.error(f"Error scanning file {filepath}: {e}\n{traceback.format_exc()}")
            messagebox.showerror("Error", f"Failed to scan file:\n{e}")
            self.status_var.set("Error during file scan.")

    def select_folder(self):
        """Handle folder selection and recursive scanning."""
        folder_path = filedialog.askdirectory(title="Select a folder")
        if not folder_path:
            return

        self.status_var.set(f"Scanning folder: {folder_path}")
        self.update_idletasks()

        # Clear previous results
        self.clear_table()
        self.results = []
        self.btn_export.config(state=tk.DISABLED)

        def progress_callback(scanned, total):
            self.status_var.set(f"Scanning folder: {folder_path} ({scanned}/{total})")
            self.update_idletasks()

        def scan_thread():
            try:
                results = self.scanner.scan_folder(folder_path, progress_callback=progress_callback)
                self.results = results
                self.populate_table(results)
                self.status_var.set(f"Folder scan completed: {len(results)} files scanned.")
                self.btn_export.config(state=tk.NORMAL)
            except Exception as e:
                logger.error(f"Error scanning folder {folder_path}: {e}\n{traceback.format_exc()}")
                messagebox.showerror("Error", f"Failed to scan folder:\n{e}")
                self.status_var.set("Error during folder scan.")

        # Run scan in separate thread to keep UI responsive
        threading.Thread(target=scan_thread, daemon=True).start()

    def clear_table(self):
        """Remove all rows from the results table."""
        for row in self.tree.get_children():
            self.tree.delete(row)

    def populate_table(self, results: List[ScanResult]):
        """Populate the treeview table with scan results."""
        self.clear_table()
        for res in results:
            tags = ()
            if res.status == "Mismatch":
                tags = ("mismatch",)
            if res.suspicious:
                tags = ("suspicious",)

            self.tree.insert("", tk.END, values=(
                res.filepath,
                res.extension,
                res.detected_type,
                res.status,
                res.suspicious or ""
            ), tags=tags)

        # Tag styles
        self.tree.tag_configure("mismatch", background="#ffcccc")  # light red
        self.tree.tag_configure("suspicious", background="#ff9999")  # stronger red

    def export_results(self):
        """Export current scan results to CSV or JSON."""
        if not self.results:
            messagebox.showinfo("No Data", "No scan results to export.")
            return

        filetypes = [("CSV files", "*.csv"), ("JSON files", "*.json")]
        filepath = filedialog.asksaveasfilename(title="Export Results",
                                                defaultextension=".csv",
                                                filetypes=filetypes)
        if not filepath:
            return

        try:
            if filepath.lower().endswith(".csv"):
                self._export_csv(filepath)
            elif filepath.lower().endswith(".json"):
                self._export_json(filepath)
            else:
                messagebox.showerror("Invalid File", "Please select a .csv or .json file extension.")
                return
            messagebox.showinfo("Export Successful", f"Results exported to:\n{filepath}")
            self.status_var.set(f"Results exported to {filepath}")
        except Exception as e:
            logger.error(f"Error exporting results: {e}\n{traceback.format_exc()}")
            messagebox.showerror("Export Error", f"Failed to export results:\n{e}")
            self.status_var.set("Error during export.")

    def _export_csv(self, filepath: str):
        """Export results to CSV file."""
        with open(filepath, mode='w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=["File Path", "Extension", "Detected Type", "Status", "Suspicious"])
            writer.writeheader()
            for res in self.results:
                writer.writerow(res.to_dict())

    def _export_json(self, filepath: str):
        """Export results to JSON file."""
        with open(filepath, mode='w', encoding='utf-8') as f:
            json.dump([res.to_dict() for res in self.results], f, indent=4)

# ---------------------------
# Main Entry Point
# ---------------------------

def main():
    # Check if python-magic is available
    try:
        _ = magic.Magic()
    except Exception as e:
        print("python-magic library is required but not found or not working properly.")
        print("Install it via: pip install python-magic")
        print(f"Error details: {e}")
        sys.exit(1)

    app = FileTypeIDToolGUI()
    app.mainloop()

if __name__ == "__main__":
    main()