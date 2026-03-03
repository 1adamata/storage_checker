# Storage Checker

> Attribution: This repository description and documentation were written with Claude.

A Windows-focused Python CLI that finds what installed apps consume the most disk space.

It combines multiple sources so results are more realistic than relying on registry values alone:
- Windows registry uninstall entries
- Real folder size scanning in Program Files locations
- Microsoft Store (AppX/UWP) packages
- Optional hidden data scan (`ProgramData`, `AppData`) with `--hidden`
- Optional vendor deep scan with `--vendor` (for tools like NVIDIA, Epic, AMD, etc.)

## Requirements

- Windows
- Python 3.10+ (works with newer versions too)
- PowerShell available on PATH (used for AppX package discovery)

No third-party Python packages are required.

## Files

- `storage_checker.py` — main script
- `run.bat` — convenience launcher (`py storage_checker.py %*`)

## Quick Start

From this repo folder:

```bat
py storage_checker.py
```

Or use the batch launcher:

```bat
run.bat
```

## Usage

```bat
py storage_checker.py [--top N] [--mode all|registry|folders|appx] [--hidden] [--vendor NAME]
```

### Common examples

```bat
py storage_checker.py
py storage_checker.py --top 20
py storage_checker.py --hidden
py storage_checker.py --mode folders --top 15
py storage_checker.py --vendor nvidia
py storage_checker.py --vendor epic
```

## Command Options

- `--top N`  
  Number of entries to show in the final ranking (default: `10`).

- `--mode all|registry|folders|appx`  
  Select which data sources to include:
  - `all` (default)
  - `registry` (installed-program entries)
  - `folders` (actual folder sizes in Program Files paths)
  - `appx` (Microsoft Store packages)

- `--hidden`  
  Includes hidden locations (`ProgramData`, `LocalAppData`, `Roaming AppData`).
  This is slower but often reveals real usage missed by default scans.

- `--vendor NAME`  
  Performs a deep scan for matching folder names across common locations,
  including DriverStore and root-level leftovers.
  This is useful when one vendor spreads files in many places.

## Output

The script prints:
- a top-N ranked list with size bars
- app name, publisher/version (when available), install location, source
- total measured size across detected apps
- optional tips for deeper scans

In vendor mode, it also prints:
- all matching folders sorted by size
- total combined size
- breakdown by location category

## Notes

- Some entries may have no detectable size due to permissions, missing paths, or metadata-only registry records.
- Hidden scans and vendor scans can take significantly longer on large systems.
- Run in a terminal with UTF-8 support for best block-character rendering.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
