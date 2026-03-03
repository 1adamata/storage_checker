"""
storage_checker.py
------------------
Finds the heaviest installed applications on Windows, including hidden locations.

Sources checked:
  1. Windows Registry (uninstall keys)        — classic installers
  2. Program Files folder scan                — actual disk use
  3. Windows Store / AppX packages            — UWP apps
  4. Hidden locations (ProgramData, AppData)  — with --hidden flag

Run:
  py storage_checker.py                       top 10 apps
  py storage_checker.py --top 20              show 20 results
  py storage_checker.py --hidden              also scan ProgramData + AppData
  py storage_checker.py --vendor nvidia       deep-scan ALL NVIDIA files everywhere
  py storage_checker.py --vendor epic
"""

import os
import sys
import argparse
import winreg
import subprocess
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

# Force UTF-8 so block characters render correctly on Windows terminals
import io
sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def bytes_to_human(size_bytes: int) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_bytes < 1024:
            return f"{size_bytes:.1f} {unit}"
        size_bytes /= 1024
    return f"{size_bytes:.1f} PB"


def get_folder_size(path: str) -> int:
    """Return total size of a directory tree in bytes. Skips inaccessible files."""
    total = 0
    try:
        with os.scandir(path) as it:
            for entry in it:
                try:
                    if entry.is_file(follow_symlinks=False):
                        total += entry.stat().st_size
                    elif entry.is_dir(follow_symlinks=False):
                        total += get_folder_size(entry.path)
                except (PermissionError, OSError):
                    pass
    except (PermissionError, OSError):
        pass
    return total


# ---------------------------------------------------------------------------
# Source 1 — Windows Registry (classic installers)
# ---------------------------------------------------------------------------

UNINSTALL_KEYS = [
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (winreg.HKEY_CURRENT_USER,  r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
]


def _read_registry_apps() -> list[dict]:
    apps = {}
    for hive, key_path in UNINSTALL_KEYS:
        try:
            with winreg.OpenKey(hive, key_path) as key:
                count = winreg.QueryInfoKey(key)[0]
                for i in range(count):
                    try:
                        sub_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, sub_name) as sub:
                            def _val(name, _sub=sub):
                                try:
                                    return winreg.QueryValueEx(_sub, name)[0]
                                except FileNotFoundError:
                                    return None

                            name = _val("DisplayName")
                            if not name:
                                continue
                            if _val("SystemComponent") == 1:
                                continue
                            if _val("ReleaseType") in ("Update", "Hotfix"):
                                continue
                            if _val("ParentDisplayName"):
                                continue

                            estimated_kb = _val("EstimatedSize")
                            install_loc  = _val("InstallLocation") or ""
                            publisher    = _val("Publisher") or ""
                            version      = _val("DisplayVersion") or ""
                            size_bytes   = (estimated_kb * 1024) if isinstance(estimated_kb, int) else None

                            key_id = name.strip().lower()
                            if key_id not in apps or (size_bytes and apps[key_id]["size_bytes"] is None):
                                apps[key_id] = {
                                    "name":        name.strip(),
                                    "publisher":   publisher,
                                    "version":     version,
                                    "install_loc": install_loc.strip(),
                                    "size_bytes":  size_bytes,
                                    "source":      "Registry",
                                }
                    except (OSError, PermissionError):
                        pass
        except (OSError, PermissionError):
            pass
    return list(apps.values())


# ---------------------------------------------------------------------------
# Source 2 — Folder scan (actual disk usage)
# ---------------------------------------------------------------------------

# Standard install locations (always scanned)
PROGRAM_DIRS = [
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    os.path.expandvars(r"%LOCALAPPDATA%\Programs"),
]

# Hidden locations — only with --hidden or --vendor
HIDDEN_DIRS = [
    r"C:\ProgramData",
    os.path.expandvars(r"%LOCALAPPDATA%"),
    os.path.expandvars(r"%APPDATA%"),
]

# Windows driver store — only searched in --vendor mode
DRIVER_STORE = r"C:\Windows\System32\DriverStore\FileRepository"

# Root-level vendor folders sometimes left by installers (e.g. C:\NVIDIA, C:\AMD)
DRIVE_ROOTS = ["C:\\"]


def _collect_folders(base_dirs: list[str]) -> list[tuple[str, str]]:
    """Return (name, full_path) for every direct subdirectory in each base dir."""
    folders = []
    for base in base_dirs:
        if not os.path.isdir(base):
            continue
        try:
            for entry in os.scandir(base):
                if entry.is_dir(follow_symlinks=False):
                    folders.append((entry.name, entry.path))
        except PermissionError:
            pass
    return folders


def _measure_folders(folders: list[tuple[str, str]], label: str) -> list[dict]:
    """Measure sizes in parallel and return list of dicts."""
    if not folders:
        return []
    print(f"  Scanning {len(folders)} {label} folders...", flush=True)
    results = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = {ex.submit(get_folder_size, path): (name, path) for name, path in folders}
        done = 0
        for f in as_completed(futures):
            name, path = futures[f]
            size = f.result()
            done += 1
            if done % 30 == 0:
                print(f"  ... {done}/{len(folders)}", flush=True)
            if size > 0:
                results.append({
                    "name":        name,
                    "publisher":   "",
                    "version":     "",
                    "install_loc": path,
                    "size_bytes":  size,
                    "source":      label,
                })
    return results


def _scan_program_folders() -> list[dict]:
    folders = _collect_folders(PROGRAM_DIRS)
    return _measure_folders(folders, "ProgramFiles")


def _scan_hidden_folders() -> list[dict]:
    folders = _collect_folders(HIDDEN_DIRS)
    return _measure_folders(folders, "HiddenData")


# ---------------------------------------------------------------------------
# Source 3 — Windows Store / AppX packages
# ---------------------------------------------------------------------------

def _read_appx_apps() -> list[dict]:
    ps_cmd = (
        "Get-AppxPackage | "
        "Select-Object Name, Publisher, Version, InstallLocation | "
        "ConvertTo-Json -Compress"
    )
    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True, text=True, timeout=60
        )
        if result.returncode != 0 or not result.stdout.strip():
            return []
        data = json.loads(result.stdout)
        if isinstance(data, dict):
            data = [data]
    except Exception:
        return []

    apps = []
    for pkg in data:
        loc = pkg.get("InstallLocation") or ""
        if not loc or not os.path.isdir(loc):
            continue
        raw_name = pkg.get("Name", "")
        name = raw_name.rsplit("_", 1)[0] if "_" in raw_name else raw_name
        apps.append({
            "name":        name,
            "publisher":   pkg.get("Publisher", ""),
            "version":     pkg.get("Version", ""),
            "install_loc": loc,
            "size_bytes":  None,
            "source":      "AppX",
        })
    return apps


def _measure_appx_sizes(apps: list[dict]) -> list[dict]:
    if not apps:
        return []
    print(f"  Measuring {len(apps)} Store app folders...", flush=True)
    measured = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = {ex.submit(get_folder_size, a["install_loc"]): a for a in apps}
        for f in as_completed(futures):
            app = dict(futures[f])
            app["size_bytes"] = f.result()
            if app["size_bytes"] > 0:
                measured.append(app)
    return measured


# ---------------------------------------------------------------------------
# Merge & deduplicate
# ---------------------------------------------------------------------------

def _merge(*source_lists) -> list[dict]:
    all_apps: list[dict] = []
    seen_locs: set[str] = set()
    seen_names: set[str] = set()

    def _add(app):
        loc  = (app.get("install_loc") or "").strip().lower().rstrip("\\/")
        name = app["name"].strip().lower()
        if loc and loc in seen_locs:
            return
        if name in seen_names and not loc:
            return
        if loc:
            seen_locs.add(loc)
        seen_names.add(name)
        all_apps.append(app)

    # Real-measured sources first (highest size wins dedup)
    combined = []
    for lst in source_lists:
        combined.extend(lst)
    for a in sorted(combined, key=lambda x: x.get("size_bytes") or 0, reverse=True):
        _add(a)
    return all_apps


# ---------------------------------------------------------------------------
# Vendor deep-scan
# ---------------------------------------------------------------------------

def _vendor_scan(keyword: str) -> None:
    """
    Find EVERY folder on the system whose name contains 'keyword' and measure it.
    Searches: Program Files, ProgramData, AppData, DriverStore, drive roots.
    """
    kw = keyword.lower()
    print(f"\n=== Vendor Deep-Scan: '{keyword}' ===\n")

    search_bases = PROGRAM_DIRS + HIDDEN_DIRS + DRIVE_ROOTS

    # DriverStore: match subfolders whose name starts with keyword
    driver_matches: list[tuple[str, str]] = []
    if os.path.isdir(DRIVER_STORE):
        try:
            for entry in os.scandir(DRIVER_STORE):
                if entry.is_dir() and kw in entry.name.lower():
                    driver_matches.append((entry.name, entry.path))
        except PermissionError:
            pass

    # All other locations: first-level subfolders matching keyword
    matches: list[tuple[str, str]] = []
    for base in search_bases:
        if not os.path.isdir(base):
            continue
        try:
            for entry in os.scandir(base):
                if entry.is_dir(follow_symlinks=False) and kw in entry.name.lower():
                    matches.append((entry.name, entry.path))
        except PermissionError:
            pass

    # Also check for root-level folders like C:\NVIDIA
    for root in DRIVE_ROOTS:
        try:
            for entry in os.scandir(root):
                if entry.is_dir(follow_symlinks=False) and kw in entry.name.lower():
                    if (entry.name, entry.path) not in matches:
                        matches.append((entry.name, entry.path))
        except PermissionError:
            pass

    all_matches = matches + driver_matches
    if not all_matches:
        print(f"  No folders found matching '{keyword}'.")
        return

    print(f"  Found {len(all_matches)} matching folders. Measuring sizes...\n")

    results: list[tuple[str, str, int]] = []
    with ThreadPoolExecutor(max_workers=8) as ex:
        futures = {ex.submit(get_folder_size, path): (name, path) for name, path in all_matches}
        for f in as_completed(futures):
            name, path = futures[f]
            size = f.result()
            results.append((name, path, size))

    results.sort(key=lambda x: x[2], reverse=True)
    total = sum(r[2] for r in results)

    bar_width = 28
    max_size  = results[0][2] if results[0][2] > 0 else 1

    print(f"  {'FOLDER':<38}  {'SIZE':>10}  LOCATION")
    print("  " + "-" * 80)
    for name, path, size in results:
        if size == 0:
            continue
        bar = "█" * int((size / max_size) * bar_width)
        size_str = bytes_to_human(size)
        short_name = name[:36]
        # Shorten path: hide username
        display_path = path.replace(os.path.expandvars("%USERPROFILE%"), "~")
        print(f"  {short_name:<38}  {size_str:>10}  {display_path[:55]}")
        print(f"  {'':38}  [{bar:<{bar_width}}]")

    print()
    print(f"  TOTAL size of all '{keyword}' folders: {bytes_to_human(total)}")

    # Breakdown by category
    categories = {}
    for name, path, size in results:
        if size == 0:
            continue
        p = path.lower()
        if "driverstore" in p:
            cat = "Windows DriverStore"
        elif "programdata" in p:
            cat = "ProgramData (shared data)"
        elif "program files (x86)" in p:
            cat = "Program Files (x86)"
        elif "program files" in p:
            cat = "Program Files"
        elif "appdata\\local" in p or "appdata/local" in p:
            cat = "AppData\\Local (user cache/data)"
        elif "appdata\\roaming" in p or "appdata/roaming" in p:
            cat = "AppData\\Roaming (user settings)"
        elif p.startswith("c:\\") and p.count("\\") == 1:
            cat = "Drive root (installer leftovers)"
        else:
            cat = "Other"
        categories[cat] = categories.get(cat, 0) + size

    print(f"\n  Breakdown by location:")
    for cat, size in sorted(categories.items(), key=lambda x: x[1], reverse=True):
        pct = (size / total * 100) if total else 0
        print(f"    {cat:<38}  {bytes_to_human(size):>10}  ({pct:.1f}%)")
    print()


# ---------------------------------------------------------------------------
# Print top-N results
# ---------------------------------------------------------------------------

def _print_top(apps: list[dict], top_n: int) -> None:
    with_size    = [a for a in apps if a.get("size_bytes")]
    without_size = [a for a in apps if not a.get("size_bytes")]
    top = sorted(with_size, key=lambda x: x["size_bytes"], reverse=True)[:top_n]

    bar_width = 30
    max_size  = top[0]["size_bytes"] if top else 1

    print("=" * 70)
    print(f"  TOP {top_n} HEAVIEST APPLICATIONS")
    print("=" * 70)

    for i, app in enumerate(top, 1):
        size_str = bytes_to_human(app["size_bytes"])
        bar_len  = int((app["size_bytes"] / max_size) * bar_width)
        bar      = "█" * bar_len + "░" * (bar_width - bar_len)
        name     = app["name"][:40]
        src      = app["source"]
        version  = f"v{app['version']}" if app.get("version") else ""
        pub      = (app.get("publisher") or "")[:25]

        print(f"\n  #{i:>2}  {name}")
        if pub:
            print(f"       Publisher : {pub}  {version}")
        if app.get("install_loc"):
            loc = app["install_loc"].replace(os.path.expandvars("%USERPROFILE%"), "~")
            print(f"       Location  : {loc[:60]}")
        print(f"       Size      : {size_str:>10}  [{bar}]  ({src})")

    print("\n" + "=" * 70)

    if without_size:
        print(f"\n  Note: {len(without_size)} apps had no detectable size.")
    total = sum(a["size_bytes"] for a in with_size)
    print(f"  Total measured across all {len(with_size)} apps: {bytes_to_human(total)}\n")


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Find heaviest installed apps on Windows")
    parser.add_argument("--top",    type=int, default=10,
                        help="Number of results to show (default: 10)")
    parser.add_argument("--mode",   choices=["all", "registry", "folders", "appx"], default="all",
                        help="Sources to use (default: all)")
    parser.add_argument("--hidden", action="store_true",
                        help="Also scan ProgramData + AppData (slower, finds hidden app data)")
    parser.add_argument("--vendor", type=str, default=None,
                        help="Deep-scan a specific vendor everywhere, e.g. --vendor nvidia")
    args = parser.parse_args()

    print("\n=== Windows Storage Checker ===\n")

    # --- Vendor deep-scan mode ---
    if args.vendor:
        _vendor_scan(args.vendor)
        return

    # --- Normal top-N mode ---
    registry_apps, folder_apps, appx_apps, hidden_apps = [], [], [], []

    if args.mode in ("all", "registry"):
        print("[1/4] Reading registry (installed programs)...")
        registry_apps = _read_registry_apps()
        print(f"      Found {len(registry_apps)} entries.\n")

    if args.mode in ("all", "folders"):
        print("[2/4] Scanning Program Files folders (real disk usage)...")
        folder_apps = _scan_program_folders()
        print(f"      Found {len(folder_apps)} folders.\n")

    if args.mode in ("all", "appx"):
        print("[3/4] Querying Windows Store (AppX) packages...")
        raw_appx  = _read_appx_apps()
        appx_apps = _measure_appx_sizes(raw_appx)
        print(f"      Found {len(appx_apps)} packages.\n")

    if args.hidden or args.mode in ("all",):
        if args.hidden:
            print("[4/4] Scanning hidden locations (ProgramData + AppData)...")
            hidden_apps = _scan_hidden_folders()
            print(f"      Found {len(hidden_apps)} entries.\n")
        else:
            print("[4/4] Skipping hidden locations (use --hidden to include them).\n")

    combined = _merge(folder_apps, appx_apps, hidden_apps, registry_apps)
    _print_top(combined, args.top)

    if not args.hidden:
        print("  Tip: run with --hidden to also include ProgramData and AppData.")
        print("  Tip: run with --vendor <name> to see the TRUE size of any app\n"
              "       (e.g. 'py storage_checker.py --vendor nvidia')\n")


if __name__ == "__main__":
    main()
