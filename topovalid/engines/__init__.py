from .base import ValidationEngine
from .adjacency import AdjacencyEngine
from .attribute import AttributeEngine

ENGINES = {AdjacencyEngine.name: AdjacencyEngine, AttributeEngine.name: AttributeEngine}

__all__ = ["ValidationEngine", "AdjacencyEngine", "AttributeEngine", "ENGINES"]
