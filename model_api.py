from flask import Flask, request, jsonify
import joblib, numpy as np, requests, os
from dotenv import load_dotenv
from datetime import datetime, timezone

load_dotenv()

PORT = int(os.getenv("API_PORT", "5000"))
ES_URL = os.getenv("ES_URL", "http://localhost:9200")
INDEX = os.getenv("ES_INDEX", "iot-alerts")
MODEL_PATH = os.getenv("MODEL_PATH", "isolation_forest.joblib")

FEATURE_ORDER = ["duration","orig_bytes","resp_bytes","pkts","proto_TCP","proto_UDP"]

app = Flask(__name__)
model = joblib.load(MODEL_PATH)

def to_row(d):
    return np.array([[float(d.get(f, 0)) for f in FEATURE_ORDER]], dtype=float)

@app.route("/predict", methods=["POST"])
def predict():
    data = request.get_json(force=True, silent=True) or {}
    X = to_row(data)
    y = int(model.predict(X)[0])
    doc = {"anomaly": (y == -1), "features": data, "ts": datetime.now(timezone.utc).isoformat()}
    try:
        requests.post(f"{ES_URL}/{INDEX}/_doc", json=doc, timeout=1.5)
    except Exception:
        pass
    return jsonify(doc)

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
