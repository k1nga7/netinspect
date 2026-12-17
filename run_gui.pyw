# -*- coding: utf-8 -*-
"""双击启动网络巡检工具图形界面（无控制台窗口）。"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from netinspect.gui import main

if __name__ == "__main__":
    raise SystemExit(main())
