import os
import time
from typing import Dict, Generator, Tuple

class LogTailer:
    def __init__(self, filepaths: Dict[str, str]):
        """
        Args:
            filepaths: Dictionary mapping a tag/category (e.g. 'web', 'auth') to a file path.
        """
        self.filepaths = {cat: path for cat, path in filepaths.items() if path}
        self.offsets: Dict[str, int] = {}
        
        # Initialize offsets to current end of files
        for category, path in self.filepaths.items():
            if os.path.exists(path):
                try:
                    self.offsets[category] = os.path.getsize(path)
                except Exception:
                    self.offsets[category] = 0

    def tail(self) -> Generator[Tuple[str, str], None, None]:
        """
        Yields (category, line) as new lines are appended to any of the monitored files.
        Avoids holding active file handles open to prevent locking issues on Windows.
        """
        while True:
            # Check for dynamically created files
            for category, path in self.filepaths.items():
                if category not in self.offsets and os.path.exists(path):
                    try:
                        self.offsets[category] = os.path.getsize(path)
                    except Exception:
                        self.offsets[category] = 0

            read_any = False
            for category, path in self.filepaths.items():
                if not os.path.exists(path):
                    continue

                try:
                    current_size = os.path.getsize(path)
                    last_offset = self.offsets.get(category, 0)

                    # Handle rotation/truncation
                    if current_size < last_offset:
                        last_offset = 0

                    if current_size > last_offset:
                        # Open, read new lines, update offset, and close immediately
                        with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                            f.seek(last_offset)
                            lines = f.readlines()
                            self.offsets[category] = f.tell()

                        for line in lines:
                            read_any = True
                            yield category, line.rstrip('\r\n')
                except Exception:
                    # Fail silently in case of temporary file locks during active writes
                    pass

            if not read_any:
                time.sleep(0.2)

    def close(self):
        # Kept for interface compatibility
        pass
