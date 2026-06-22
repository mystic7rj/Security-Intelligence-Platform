"""
Abstract ETL pipeline: extract → transform → load → run.

Subclasses implement the three core steps; ``run()`` orchestrates them.
"""

import abc
import logging
from typing import Any

logger = logging.getLogger(__name__)


class Pipeline(abc.ABC):
    """Base class for all ETL pipelines.

    Args:
        name: Human-readable pipeline identifier used in logs.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    @abc.abstractmethod
    def extract(self) -> Any:
        """Pull raw data from the source."""

    @abc.abstractmethod
    def transform(self, raw_data: Any) -> Any:
        """Normalise / clean the extracted data."""

    @abc.abstractmethod
    def load(self, transformed_data: Any) -> None:
        """Persist the transformed data."""

    def run(self) -> Any:
        """Execute the full extract → transform → load cycle.

        Returns:
            The transformed data (useful for chaining or inspection).
        """
        logger.info("[%s] Starting extraction …", self.name)
        raw = self.extract()
        logger.info("[%s] Extraction complete — transforming …", self.name)
        transformed = self.transform(raw)
        logger.info("[%s] Transformation complete — loading …", self.name)
        self.load(transformed)
        logger.info("[%s] Pipeline finished.", self.name)
        return transformed
