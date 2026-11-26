"""Zero-Bloat Native PDF Report Exporter using Pre-Installed Local Chrome or Edge Headless."""

from __future__ import annotations

import os
import shutil
import subprocess  # nosec B404 - vetted headless browser PDF print wrapper with shell=False
from pathlib import Path

BROWSER_CANDIDATES_WINDOWS: tuple[str, ...] = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
)


def find_headless_browser() -> str | None:
    """Locates an already-installed Chrome, Edge, or Chromium binary without downloading extra runtimes."""
    env_override = os.environ.get("AEGIS_PDF_BROWSER")
    if env_override and Path(env_override).exists():
        return env_override
    for candidate in BROWSER_CANDIDATES_WINDOWS:
        if Path(candidate).exists():
            return candidate
    for name in ("google-chrome", "chromium", "msedge", "chrome"):
        found = shutil.which(name)
        if found:
            return found
    return None


def export_html_to_pdf(html_path: Path, pdf_path: Path, timeout: int = 30) -> tuple[bool, str]:
    """Renders a self-contained HTML report to PDF using local headless Chrome/Edge."""
    browser = find_headless_browser()
    if not browser:
        return False, "Browser Chrome/Edge tidak ditemukan untuk ekspor PDF otomatis."

    src = html_path.resolve()
    dst = pdf_path.resolve()
    dst.parent.mkdir(parents=True, exist_ok=True)
    file_uri = src.as_uri()

    cmd = [
        browser,
        "--headless=new",
        "--disable-gpu",
        "--no-first-run",
        "--no-default-browser-check",
        "--allow-file-access-from-files",
        "--no-pdf-header-footer",
        f"--print-to-pdf={dst}",
        file_uri,
    ]
    try:
        proc = subprocess.run(  # nosec B603 - explicit argv list, shell=False, local file URI only
            cmd,
            shell=False,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"Ekspor PDF gagal: {exc}"

    if dst.exists() and dst.stat().st_size > 500:
        return True, f"PDF berhasil dibuat ({dst.stat().st_size} bytes) via {Path(browser).name}."
    return False, f"Browser keluar dengan kode {proc.returncode} tanpa menghasilkan PDF valid."
