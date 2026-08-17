"""
SecureWatch AI - ML Anomaly Detection Engine
Uses Isolation Forest + statistical baselines for behavioral anomaly detection
"""
import os
import pickle
import numpy as np
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
import joblib
from loguru import logger
from motor.motor_asyncio import AsyncIOMotorDatabase


MODEL_DIR = "./ml/models"
MODEL_PATH = os.path.join(MODEL_DIR, "anomaly_detector.pkl")
SCALER_PATH = os.path.join(MODEL_DIR, "scaler.pkl")

# Feature extraction config
FEATURE_COLUMNS = [
    "hour_of_day",
    "day_of_week",
    "failed_login_count",
    "success_login_count",
    "distinct_ips",
    "distinct_usernames",
    "malicious_ip_hits",
    "port_scan_events",
    "data_transfer_events",
    "privilege_escalation_events",
    "unusual_hour_flag",
    "weekend_flag",
]


def _extract_features(stats: Dict) -> np.ndarray:
    """Convert aggregated log stats into feature vector."""
    now = datetime.utcnow()
    hour = now.hour
    dow = now.weekday()  # 0=Monday, 6=Sunday

    features = [
        hour,
        dow,
        stats.get("failed_logins", 0),
        stats.get("successful_logins", 0),
        stats.get("distinct_ips", 0),
        stats.get("distinct_usernames", 0),
        stats.get("malicious_ip_hits", 0),
        stats.get("port_scans", 0),
        stats.get("data_transfers", 0),
        stats.get("privilege_escalations", 0),
        1 if (hour < 6 or hour > 22) else 0,  # unusual_hour_flag
        1 if dow >= 5 else 0,                   # weekend_flag
    ]
    return np.array(features).reshape(1, -1)


class AnomalyDetector:
    """Isolation Forest-based anomaly detector for security events."""

    def __init__(self):
        self.model: Optional[Pipeline] = None
        self.is_trained = False
        self._load_or_initialize()

    def _load_or_initialize(self):
        """Load existing model or create a new untrained one."""
        os.makedirs(MODEL_DIR, exist_ok=True)
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
                self.is_trained = True
                logger.success("Anomaly detection model loaded from disk")
            except Exception as e:
                logger.warning(f"Failed to load model: {e}, initializing new one")
                self._initialize_model()
        else:
            self._initialize_model()

    def _initialize_model(self):
        """Initialize a fresh Isolation Forest pipeline."""
        self.model = Pipeline([
            ("scaler", StandardScaler()),
            ("isolation_forest", IsolationForest(
                n_estimators=100,
                contamination=0.15,
                random_state=42,
                n_jobs=-1,
            )),
        ])
        self.is_trained = False
        logger.info("New anomaly detection model initialized")

    def train(self, X: np.ndarray) -> bool:
        """Train the model on historical feature data."""
        try:
            if len(X) < 10:
                logger.warning("Not enough data to train anomaly detector (need >= 10 samples)")
                return False
            self.model.fit(X)
            self.is_trained = True
            joblib.dump(self.model, MODEL_PATH)
            logger.success(f"Anomaly model trained on {len(X)} samples and saved")
            return True
        except Exception as e:
            logger.error(f"Model training failed: {e}")
            return False

    def predict(self, features: np.ndarray) -> Tuple[bool, float]:
        """
        Predict if a feature vector is anomalous.
        Returns (is_anomaly, confidence_score).
        """
        if not self.is_trained:
            # Use heuristic fallback when model not yet trained
            return self._heuristic_detection(features)

        try:
            prediction = self.model.predict(features)
            # decision_function gives anomaly score (-ve = anomaly)
            score = float(self.model.decision_function(features)[0])
            # Normalize to 0-1 confidence
            confidence = float(max(0.0, min(1.0, (0.5 - score) / 0.5)))
            is_anomaly = bool(prediction[0] == -1)
            return is_anomaly, round(confidence, 3)
        except Exception as e:
            logger.error(f"Prediction error: {e}")
            return False, 0.0

    def _heuristic_detection(self, features: np.ndarray) -> Tuple[bool, float]:
        """Rule-based fallback when model is not trained."""
        f = features.flatten()
        # f[2] = failed_logins, f[6] = malicious_ip_hits, f[7] = port_scans
        score = 0.0
        if f[2] > 10:   score += 0.3   # Many failed logins
        if f[6] > 0:    score += 0.4   # Malicious IP hits
        if f[7] > 0:    score += 0.2   # Port scans
        if f[10] == 1:  score += 0.1   # Unusual hour
        is_anomaly = bool(score >= 0.5)
        return is_anomaly, float(min(score, 1.0))

    def score_event(self, stats: Dict) -> Dict[str, Any]:
        """Score a security event window and return analysis."""
        features = _extract_features(stats)
        is_anomaly, confidence = self.predict(features)
        is_anomaly = bool(is_anomaly)
        confidence = float(confidence)

        risk_level = "low"
        if confidence > 0.8:
            risk_level = "critical"
        elif confidence > 0.6:
            risk_level = "high"
        elif confidence > 0.4:
            risk_level = "medium"

        anomaly_score = float(round(1.0 - confidence if not is_anomaly else confidence, 3))
        return {
            "is_anomaly": is_anomaly,
            "confidence_score": confidence,
            "anomaly_score": anomaly_score,
            "risk_level": risk_level,
            "features_used": FEATURE_COLUMNS,
            "model_type": "IsolationForest" if self.is_trained else "Heuristic",
            "timestamp": datetime.utcnow().isoformat(),
        }


# Global detector instance
detector = AnomalyDetector()


async def collect_training_features(db: AsyncIOMotorDatabase) -> np.ndarray:
    """Collect historical log data and extract feature vectors for training."""
    features_list = []
    now = datetime.utcnow()

    # Use 30-day history, sampled in 1-hour windows
    for days_back in range(30, 0, -1):
        for hour in range(24):
            window_start = now - timedelta(days=days_back, hours=-hour)
            window_end = window_start + timedelta(hours=1)

            stats = await _compute_window_stats(db, window_start, window_end)
            feat = _extract_features(stats).flatten()
            features_list.append(feat)

    return np.array(features_list) if features_list else np.array([]).reshape(0, len(FEATURE_COLUMNS))


async def _compute_window_stats(
    db: AsyncIOMotorDatabase,
    start: datetime,
    end: datetime,
) -> Dict:
    """Aggregate log statistics for a time window."""
    query = {"timestamp": {"$gte": start, "$lt": end}}

    pipeline_failed = [
        {"$match": {**query, "event_id": "4625"}},
        {"$count": "count"},
    ]
    pipeline_success = [
        {"$match": {**query, "event_id": "4624"}},
        {"$count": "count"},
    ]
    pipeline_distinct_ips = [
        {"$match": query},
        {"$group": {"_id": "$source_ip"}},
        {"$count": "count"},
    ]
    pipeline_distinct_users = [
        {"$match": query},
        {"$group": {"_id": "$username"}},
        {"$count": "count"},
    ]

    failed_res = await db.logs.aggregate(pipeline_failed).to_list(1)
    success_res = await db.logs.aggregate(pipeline_success).to_list(1)
    distinct_ip_res = await db.logs.aggregate(pipeline_distinct_ips).to_list(1)
    distinct_user_res = await db.logs.aggregate(pipeline_distinct_users).to_list(1)

    malicious = await db.logs.count_documents({**query, "is_malicious": True})
    port_scans = await db.logs.count_documents({**query, "event_type": "port_scan"})
    exfil = await db.logs.count_documents({**query, "event_type": "data_exfiltration"})
    privesc = await db.logs.count_documents({**query, "event_type": "privilege_escalation"})

    return {
        "failed_logins": failed_res[0]["count"] if failed_res else 0,
        "successful_logins": success_res[0]["count"] if success_res else 0,
        "distinct_ips": distinct_ip_res[0]["count"] if distinct_ip_res else 0,
        "distinct_usernames": distinct_user_res[0]["count"] if distinct_user_res else 0,
        "malicious_ip_hits": malicious,
        "port_scans": port_scans,
        "data_transfers": exfil,
        "privilege_escalations": privesc,
    }


async def retrain_model(db: AsyncIOMotorDatabase) -> Dict[str, Any]:
    """Retrain the anomaly detection model with latest data."""
    logger.info("Starting model retraining...")
    X = await collect_training_features(db)

    if len(X) == 0:
        return {"success": False, "message": "No training data available"}

    success = detector.train(X)
    return {
        "success": success,
        "training_samples": len(X),
        "timestamp": datetime.utcnow().isoformat(),
        "model_type": "IsolationForest",
    }


async def analyze_current_window(db: AsyncIOMotorDatabase) -> Dict[str, Any]:
    """Analyze the current 15-minute window for anomalies."""
    now = datetime.utcnow()
    window_start = now - timedelta(minutes=15)
    stats = await _compute_window_stats(db, window_start, now)
    result = detector.score_event(stats)
    result["window_stats"] = stats
    return result
