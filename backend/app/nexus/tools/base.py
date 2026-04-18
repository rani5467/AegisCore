from abc import ABC, abstractmethod
from typing import List, Dict, Any

class ToolAdapter(ABC):
    name: str = "base"
    description: str = "Base tool adapter"

    @abstractmethod
    def build_command(self, target: str, options: dict) -> List[str]:
        pass

    @abstractmethod
    def parse_output(self, raw_output: str) -> dict:
        pass
