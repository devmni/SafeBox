"""Built-in vector (SVG) icons and watermark renderer for SafeBox."""

from __future__ import annotations

import sys
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import QByteArray, QRectF, Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

from safebox.constants import (
    AUDIO_EXTENSIONS,
    IMAGE_EXTENSIONS,
    PDF_EXTENSIONS,
    TEXT_EXTENSIONS,
    VIDEO_EXTENSIONS,
)

_SVGS: dict[str, str] = {
    "app_lock": """<svg viewBox="0 0 64 64" xmlns="http://www.w3.org/2000/svg">
      <path d="M6 16a5 5 0 0 1 5-5h14l6 6h22a5 5 0 0 1 5 5v26a5 5 0 0 1-5 5H11a5 5 0 0 1-5-5V16z" fill="#6F7B88" stroke="#3F4852" stroke-width="2"/>
      <circle cx="46" cy="43" r="15" fill="#46525E" stroke="#FFFFFF" stroke-width="3"/>
      <path d="M40 41v-4a6 6 0 0 1 12 0v4" fill="none" stroke="#F6C945" stroke-width="3" stroke-linecap="round"/>
      <rect x="38" y="41" width="16" height="12" rx="2.5" fill="#F6C945"/>
      <circle cx="46" cy="46.5" r="1.8" fill="#3B434D"/>
    </svg>""",
    "padlock_gold": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M15 21v-6a9 9 0 0 1 18 0v6" fill="none" stroke="#D9E1E8" stroke-width="4.5" stroke-linecap="round"/>
      <rect x="10" y="20" width="28" height="22" rx="4" fill="#E6C24C" stroke="#8C6D14" stroke-width="2"/>
      <rect x="13" y="23" width="22" height="6" rx="2" fill="#F7DE7C" opacity="0.7"/>
      <circle cx="24" cy="30" r="2.8" fill="#4B3B0A"/>
      <rect x="22.8" y="31.5" width="2.4" height="5" rx="1" fill="#4B3B0A"/>
    </svg>""",
    "status_vault": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M4 12a3 3 0 0 1 3-3h11l4 4h17a3 3 0 0 1 3 3v19a3 3 0 0 1-3 3H7a3 3 0 0 1-3-3V12z" fill="#7C858E"/>
      <circle cx="35" cy="34" r="11" fill="#1E252B" stroke="#FFFFFF" stroke-width="2.5"/>
      <path d="M31 33v-2.5a4 4 0 0 1 8 0V33" fill="none" stroke="#FFFFFF" stroke-width="2.2"/>
      <rect x="30" y="33" width="10" height="8" rx="1.5" fill="#FFFFFF"/>
    </svg>""",
    "watermark": """<svg viewBox="0 0 220 180" xmlns="http://www.w3.org/2000/svg">
      <path d="M16 32a12 12 0 0 1 12-12h52l16 18h80a12 12 0 0 1 12 12v80a12 12 0 0 1-12 12H28a12 12 0 0 1-12-12V32z" fill="#C4C9CE"/>
      <circle cx="155" cy="115" r="52" fill="#8C939B" stroke="#FFFFFF" stroke-width="10"/>
      <path d="M135 110v-14a20 20 0 0 1 40 0v14" fill="none" stroke="#FFFFFF" stroke-width="10" stroke-linecap="round"/>
      <rect x="128" y="108" width="54" height="40" rx="8" fill="#FFFFFF"/>
      <circle cx="155" cy="125" r="5" fill="#8C939B"/>
      <rect x="152.5" y="128" width="5" height="10" rx="2" fill="#8C939B"/>
    </svg>""",
    "folder": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M4 12a4 4 0 0 1 4-4h11l5 5h16a4 4 0 0 1 4 4v21a4 4 0 0 1-4 4H8a4 4 0 0 1-4-4V12z" fill="#F2C94C" stroke="#C5981D" stroke-width="1.8"/>
      <path d="M4 17h40v21a4 4 0 0 1-4 4H8a4 4 0 0 1-4-4V17z" fill="#F7D76E" stroke="#C5981D" stroke-width="1.6"/>
    </svg>""",
    "file_video": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M10 6h19l9 9v27a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" fill="#FFFFFF" stroke="#9EA7B3" stroke-width="1.8"/>
      <path d="M29 6v9h9" fill="#E3E8EE" stroke="#9EA7B3" stroke-width="1.5"/>
      <circle cx="24" cy="28" r="10" fill="#E66C24"/>
      <polygon points="21,23 30,28 21,33" fill="#FFFFFF"/>
    </svg>""",
    "file_audio": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M10 6h19l9 9v27a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" fill="#FFFFFF" stroke="#9EA7B3" stroke-width="1.8"/>
      <path d="M29 6v9h9" fill="#E3E8EE" stroke="#9EA7B3" stroke-width="1.5"/>
      <path d="M22 33V20l10-2.5V30" fill="none" stroke="#6E49C9" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
      <circle cx="19.5" cy="33.5" r="3.2" fill="#6E49C9"/>
      <circle cx="29.5" cy="30.5" r="3.2" fill="#6E49C9"/>
    </svg>""",
    "file_image": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <rect x="6" y="9" width="36" height="30" rx="3" fill="#FFFFFF" stroke="#7E97B0" stroke-width="2"/>
      <rect x="9" y="12" width="30" height="24" rx="1.5" fill="#D9EEFA"/>
      <circle cx="17" cy="19" r="3" fill="#F2C94C"/>
      <polygon points="10,35 20,23 27,30 32,25 38,35" fill="#4BA366"/>
    </svg>""",
    "file_pdf": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M10 6h19l9 9v27a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" fill="#FFFFFF" stroke="#9EA7B3" stroke-width="1.8"/>
      <path d="M29 6v9h9" fill="#E3E8EE" stroke="#9EA7B3" stroke-width="1.5"/>
      <rect x="11" y="24" width="26" height="12" rx="2" fill="#D63B3B"/>
      <text x="24" y="33" text-anchor="middle" font-family="Segoe UI, Arial" font-size="9.5" font-weight="700" fill="#FFFFFF">PDF</text>
    </svg>""",
    "file_text": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M10 6h19l9 9v27a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" fill="#FFFFFF" stroke="#9EA7B3" stroke-width="1.8"/>
      <path d="M29 6v9h9" fill="#E3E8EE" stroke="#9EA7B3" stroke-width="1.5"/>
      <line x1="14" y1="21" x2="34" y2="21" stroke="#3F78C8" stroke-width="2.4" stroke-linecap="round"/>
      <line x1="14" y1="27" x2="34" y2="27" stroke="#7A8A9C" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="14" y1="33" x2="27" y2="33" stroke="#7A8A9C" stroke-width="2.2" stroke-linecap="round"/>
    </svg>""",
    "file_generic": """<svg viewBox="0 0 48 48" xmlns="http://www.w3.org/2000/svg">
      <path d="M10 6h19l9 9v27a2 2 0 0 1-2 2H10a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2z" fill="#FFFFFF" stroke="#9EA7B3" stroke-width="1.8"/>
      <path d="M29 6v9h9" fill="#E3E8EE" stroke="#9EA7B3" stroke-width="1.5"/>
      <rect x="16" y="23" width="16" height="12" rx="2" fill="#E8EDF2" stroke="#98A4B3" stroke-width="1.5"/>
    </svg>""",
    "nav_back": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <circle cx="12" cy="12" r="10" fill="#4E84BE" stroke="#356190" stroke-width="1.4"/>
      <path d="M14 7l-5 5 5 5M9 12h8" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "nav_forward": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <circle cx="12" cy="12" r="10" fill="#4E84BE" stroke="#356190" stroke-width="1.4"/>
      <path d="M10 7l5 5-5 5M15 12H7" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "nav_up": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <circle cx="12" cy="12" r="10" fill="#4E84BE" stroke="#356190" stroke-width="1.4"/>
      <path d="M7 13.5l5-5 5 5M12 8.5v8" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "add_files": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M12 3v11M7 9l5 5 5-5" fill="none" stroke="#2B6DB8" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" fill="none" stroke="#536270" stroke-width="2.1" stroke-linecap="round"/>
    </svg>""",
    "new_folder": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M3 7a2 2 0 0 1 2-2h5l2 2h7a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V7z" fill="#F2D16B" stroke="#A68220" stroke-width="1.4"/>
      <path d="M12 11v6M9 14h6" stroke="#2D7E45" stroke-width="2.2" stroke-linecap="round"/>
    </svg>""",
    "export": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M12 14V3M7 8l5-5 5 5" fill="none" stroke="#2B6DB8" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3" fill="none" stroke="#536270" stroke-width="2.1" stroke-linecap="round"/>
    </svg>""",
    "caps_lock": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="2" y="2" width="20" height="20" rx="4" fill="#FFF3CD" stroke="#D39E00" stroke-width="1.5"/>
      <path d="M12 6.5l5.5 6h-3.2v3H9.7v-3H6.5L12 6.5z" fill="#856404"/>
      <rect x="8.5" y="17" width="7" height="2" rx="1" fill="#856404"/>
    </svg>""",
    "sort": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M7 4v14M3.5 14.5L7 18l3.5-3.5" fill="none" stroke="#4E6D8C" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M17 20V6M13.5 9.5L17 6l3.5 3.5" fill="none" stroke="#4E84BE" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "copy": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="8" y="8" width="11" height="13" rx="1.5" fill="#FFFFFF" stroke="#5D6B7A" stroke-width="1.8"/>
      <path d="M5 16H4.5A1.5 1.5 0 0 1 3 14.5v-10A1.5 1.5 0 0 1 4.5 3h9A1.5 1.5 0 0 1 15 4.5V5" fill="none" stroke="#5D6B7A" stroke-width="1.8"/>
    </svg>""",
    "cut": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <circle cx="6.5" cy="17.5" r="3" fill="none" stroke="#4D5D6D" stroke-width="1.8"/>
      <circle cx="17.5" cy="17.5" r="3" fill="none" stroke="#4D5D6D" stroke-width="1.8"/>
      <path d="M8.5 15L17 4M15.5 15L7 4" stroke="#4D5D6D" stroke-width="1.9" stroke-linecap="round"/>
    </svg>""",
    "paste": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="5" y="5" width="14" height="16" rx="2" fill="#E6ECF2" stroke="#5D6B7A" stroke-width="1.8"/>
      <rect x="9" y="2.5" width="6" height="4" rx="1" fill="#8C99A6" stroke="#5D6B7A" stroke-width="1.4"/>
      <line x1="8.5" y1="11" x2="15.5" y2="11" stroke="#5D6B7A" stroke-width="1.6" stroke-linecap="round"/>
      <line x1="8.5" y1="15" x2="13.5" y2="15" stroke="#5D6B7A" stroke-width="1.6" stroke-linecap="round"/>
    </svg>""",
    "delete": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M4 7h16M9 7V4h6v3M7 7l1 13h8l1-13" fill="none" stroke="#C73B3B" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "rename": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M4 20h4l11-11-4-4L4 16v4z" fill="#EEF3F8" stroke="#486787" stroke-width="1.8" stroke-linejoin="round"/>
    </svg>""",
    "view_icons": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="3" y="3" width="7" height="7" rx="1.2" fill="#4E6D8C"/>
      <rect x="14" y="3" width="7" height="7" rx="1.2" fill="#4E6D8C"/>
      <rect x="3" y="14" width="7" height="7" rx="1.2" fill="#4E6D8C"/>
      <rect x="14" y="14" width="7" height="7" rx="1.2" fill="#4E6D8C"/>
    </svg>""",
    "view_details": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <line x1="4" y1="6" x2="20" y2="6" stroke="#4E6D8C" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="4" y1="12" x2="20" y2="12" stroke="#4E6D8C" stroke-width="2.2" stroke-linecap="round"/>
      <line x1="4" y1="18" x2="20" y2="18" stroke="#4E6D8C" stroke-width="2.2" stroke-linecap="round"/>
    </svg>""",
    "preview": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="3" y="4" width="18" height="16" rx="2" fill="#FFFFFF" stroke="#4E6D8C" stroke-width="1.8"/>
      <line x1="14" y1="4" x2="14" y2="20" stroke="#4E6D8C" stroke-width="1.8"/>
      <rect x="15.5" y="7" width="4" height="5" rx="0.8" fill="#4E84BE"/>
    </svg>""",
    "vault_switch": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="3" y="5" width="18" height="14" rx="2.5" fill="none" stroke="#E5ECF2" stroke-width="1.9"/>
      <circle cx="12" cy="12" r="3" fill="none" stroke="#F6C945" stroke-width="1.9"/>
      <path d="M12 9V7M12 17v-2M9 12H7M17 12h-2" stroke="#F6C945" stroke-width="1.6" stroke-linecap="round"/>
    </svg>""",
    "drive": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="3" y="8" width="18" height="9" rx="2" fill="#DDE4EC" stroke="#5A6876" stroke-width="1.6"/>
      <circle cx="17" cy="12.5" r="1.4" fill="#32A852"/>
      <line x1="6" y1="12.5" x2="12" y2="12.5" stroke="#7A8998" stroke-width="1.6" stroke-linecap="round"/>
    </svg>""",
    "view_thumbnails": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="2.5" y="3.5" width="8.5" height="7.5" rx="1.4" fill="#D9EEFA" stroke="#4E6D8C" stroke-width="1.5"/>
      <polygon points="3.5,10 6.5,7 8.5,8.8 10,7.5 10.5,10" fill="#4BA366"/>
      <rect x="13" y="3.5" width="8.5" height="7.5" rx="1.4" fill="#D9EEFA" stroke="#4E6D8C" stroke-width="1.5"/>
      <polygon points="14,10 17,7 19,8.8 20.5,7.5 21,10" fill="#4BA366"/>
      <rect x="2.5" y="13" width="8.5" height="7.5" rx="1.4" fill="#D9EEFA" stroke="#4E6D8C" stroke-width="1.5"/>
      <polygon points="3.5,19.5 6.5,16.5 8.5,18.3 10,17 10.5,19.5" fill="#4BA366"/>
      <rect x="13" y="13" width="8.5" height="7.5" rx="1.4" fill="#D9EEFA" stroke="#4E6D8C" stroke-width="1.5"/>
      <polygon points="14,19.5 17,16.5 19,18.3 20.5,17 21,19.5" fill="#4BA366"/>
    </svg>""",
    "view_gallery": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="2.5" y="3" width="19" height="11.5" rx="1.6" fill="#D9EEFA" stroke="#4E6D8C" stroke-width="1.5"/>
      <polygon points="4,13.5 9.5,8 13.5,11.5 16.5,9 20,13.5" fill="#4BA366"/>
      <rect x="2.5" y="16.5" width="5" height="4.5" rx="1" fill="#A9C6E2" stroke="#4E6D8C" stroke-width="1.2"/>
      <rect x="9.5" y="16.5" width="5" height="4.5" rx="1" fill="#4E84BE" stroke="#355E8C" stroke-width="1.2"/>
      <rect x="16.5" y="16.5" width="5" height="4.5" rx="1" fill="#A9C6E2" stroke="#4E6D8C" stroke-width="1.2"/>
    </svg>""",
    "view_tree": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <rect x="3" y="4" width="6" height="4" rx="1" fill="#F2C94C" stroke="#A68220" stroke-width="1.2"/>
      <line x1="11" y1="6" x2="21" y2="6" stroke="#4E6D8C" stroke-width="2" stroke-linecap="round"/>
      <path d="M6 8v10h4M6 13h4" fill="none" stroke="#7E91A4" stroke-width="1.6" stroke-linecap="round"/>
      <line x1="12" y1="13" x2="21" y2="13" stroke="#4E6D8C" stroke-width="2" stroke-linecap="round"/>
      <line x1="12" y1="18" x2="21" y2="18" stroke="#4E6D8C" stroke-width="2" stroke-linecap="round"/>
    </svg>""",
    "theme_dark": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M19 14.5A7.5 7.5 0 0 1 9.5 5a7.5 7.5 0 1 0 9.5 9.5z" fill="#4E6D8C" stroke="#354C63" stroke-width="1.5" stroke-linejoin="round"/>
    </svg>""",
    "theme_light": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <circle cx="12" cy="12" r="4.5" fill="#F2C94C" stroke="#C5981D" stroke-width="1.4"/>
      <path d="M12 2.5v2.5M12 19v2.5M2.5 12H5M19 12h2.5M5.3 5.3l1.8 1.8M16.9 16.9l1.8 1.8M18.7 5.3l-1.8 1.8M7.1 16.9l-1.8 1.8" stroke="#D9A826" stroke-width="1.8" stroke-linecap="round"/>
    </svg>""",
    "shield_check": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M12 2.5L4.5 5.5v6c0 4.8 3.2 8.7 7.5 10 4.3-1.3 7.5-5.2 7.5-10v-6L12 2.5z" fill="#2E8B57" stroke="#1E623C" stroke-width="1.5" stroke-linejoin="round"/>
      <path d="M8.5 12l2.3 2.4 4.8-4.8" fill="none" stroke="#FFFFFF" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "open_external": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M14 4h6v6M10 14L20 4" fill="none" stroke="#2B6DB8" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
      <path d="M19 13v5a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2V7a2 2 0 0 1 2-2h5" fill="none" stroke="#536270" stroke-width="1.9" stroke-linecap="round"/>
    </svg>""",
    "fullscreen": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5" fill="none" stroke="#4E6D8C" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
    "exit_fullscreen": """<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
      <path d="M9 4v5H4M15 4v5h5M9 20v-5H4M15 20v-5h5" fill="none" stroke="#4E6D8C" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>""",
}


@lru_cache(maxsize=128)
def render_svg_pixmap(name: str, width: int, height: int | None = None) -> QPixmap:
    """Render an embedded SVG asset into a transparent QPixmap."""
    h = height or width
    svg_str = _SVGS.get(name, _SVGS["file_generic"])
    renderer = QSvgRenderer(QByteArray(svg_str.encode("utf-8")))
    pixmap = QPixmap(width, h)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform)
    renderer.render(painter, QRectF(0, 0, width, h))
    painter.end()
    return pixmap


@lru_cache(maxsize=1)
def get_app_icon() -> QIcon:
    """Load the SafeBox application icon from assets/safebox.ico or assets/icon.png."""
    candidates: list[Path] = []
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        candidates.extend([exe_dir / "assets" / "safebox.ico", exe_dir / "assets" / "icon.png"])
    repo_root = Path(__file__).resolve().parents[3]
    candidates.extend([repo_root / "assets" / "safebox.ico", repo_root / "assets" / "icon.png"])
    for path in candidates:
        if path.is_file():
            icon = QIcon(str(path))
            if not icon.isNull():
                return icon
    return get_icon("app_lock", 48)


@lru_cache(maxsize=128)
def get_icon(name: str, size: int = 24) -> QIcon:
    """Return a QIcon rendered from an embedded SVG."""
    return QIcon(render_svg_pixmap(name, size, size))


def icon_name_for_entry(name: str, is_dir: bool) -> str:
    """Choose the appropriate SVG icon name for a vault entry."""
    if is_dir:
        return "folder"
    ext = "." + name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in VIDEO_EXTENSIONS:
        return "file_video"
    if ext in AUDIO_EXTENSIONS:
        return "file_audio"
    if ext in IMAGE_EXTENSIONS:
        return "file_image"
    if ext in PDF_EXTENSIONS:
        return "file_pdf"
    if ext in TEXT_EXTENSIONS:
        return "file_text"
    return "file_generic"


def get_entry_icon(name: str, is_dir: bool, size: int = 48) -> QIcon:
    return get_icon(icon_name_for_entry(name, is_dir), size=size)
