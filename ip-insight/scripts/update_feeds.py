"""Download/cache all published detection feeds."""

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from services.feeds import FeedStore


if __name__ == "__main__":
    status = FeedStore().refresh(force=True)
    for name, metadata in status.items():
        print(f"{name}: {metadata['count']} ranges")
