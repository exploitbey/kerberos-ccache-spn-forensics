import sys
from pathlib import Path

REPO_KOK = Path(__file__).resolve().parents[1]
if str(REPO_KOK) not in sys.path:
    sys.path.insert(0, str(REPO_KOK))
