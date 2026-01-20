from dataclasses import dataclass
from typing import Any, Dict, List

@dataclass
class VaultData:
    entries: List[Dict[str, Any]]

    @staticmethod
    def empty() -> "VaultData":
        return VaultData(entries=[])