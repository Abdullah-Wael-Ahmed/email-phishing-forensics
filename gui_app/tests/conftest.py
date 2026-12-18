"""Configure sys.path so pytest works from either repository root or gui_app/."""

from __future__ import annotations

import sys
from pathlib import Path

GUI_APP_ROOT = Path(__file__).resolve().parent.parent
if str(GUI_APP_ROOT) not in sys.path:
    sys.path.insert(0, str(GUI_APP_ROOT))
