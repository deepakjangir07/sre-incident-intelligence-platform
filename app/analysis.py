"""The analysis cycle: rollup -> detect + explain -> correlate -> analyse correlations -> maintain incidents.

One function so ordering is guaranteed; the worker runs it every SW_ANALYZE_INTERVAL_S, and
POST /api/v1/jobs/analyze/run triggers it on demand.
"""

from datetime import datetime
from typing import Any, Dict

from sqlalchemy.orm import Session

from app.config import Settings
from app.detection.correlation import CorrelationAnalyzer
from app.detection.engine import DetectionEngine
from app.detection.features import rollup
from app.incidents.correlator import Correlator
from app.incidents.lifecycle import IncidentService


class Analyzer:
    def __init__(
        self, settings: Settings, engine: DetectionEngine, correlator: Correlator, incidents: IncidentService
    ) -> None:
        self.settings = settings
        self.engine = engine
        self.correlator = correlator
        self.incidents = incidents
        self.correlation = CorrelationAnalyzer(settings, engine.explainer)

    def run(self, db: Session, now: datetime) -> Dict[str, Any]:
        rows = rollup(db, now)
        db.commit()
        anomalies = self.engine.run(db, now)
        touched = self.correlator.process(db, anomalies, now)
        db.commit()
        correlated = self.correlation.analyze(db, touched, now)
        db.commit()
        maintenance = self.incidents.maintain(db, now)
        db.commit()
        return {
            "rollup_rows": rows,
            "signals": len(anomalies),
            "correlations": len(correlated),
            "incidents_touched": sorted(i.id for i in touched),
            **maintenance,
        }
