import time, random, requests, os
from dotenv import load_dotenv
from elasticsearch import Elasticsearch

ES = Elasticsearch(
    "http://localhost:9200",
    basic_auth=("device", "Password123")
)
INDEX_NAME = "iot_simulator"
# filepath: c:\Dashboard\IoT-Anomaly-Pipeline\device_simulator.py
# ...existing code...

# ...existing code...
API = os.getenv("API_URL", "http://127.0.0.1:8000/predict")  # default to 5050
#https://your_deployment_url
#MlBYWG5wa0I0eExXUFBTamJlZjM6OURBbU5tYmdRR2oxR1ZxNWtRZnBTZw==
ANOMALY_RATE = float(os.getenv("ANOMALY_RATE", "0.35"))  # try 0.35–0.6 for more True

def make_sample():
    if random.random() < ANOMALY_RATE:
        return c2_like_sample()
    return normal_sample()


# device_simulator.py — make 'normal' match the training distribution better
def normal_sample():
    return {
        # short flows are normal in your data
        "duration": round(random.uniform(0.003, 0.12), 3),
        # small byte counts are common; keep a little variability
        "orig_bytes": random.choice([48, 64, 96, 128, 256]),
        "resp_bytes": random.choice([48, 64, 96, 256, 512, 1500, 3000]),
        # very few packets is normal; sometimes spikes a bit
        "pkts": random.choices([1, 2, 3, 4, 5, 8, 12], weights=[25,30,20,10,8,4,3])[0],
        # mostly UDP in your set
        **({"proto_TCP": 0, "proto_UDP": 1} if random.random() < 0.85
           else {"proto_TCP": 1, "proto_UDP": 0})
    }

# Keep c2_like_sample() clearly out-of-distribution (longer duration, more pkts, bigger resp_bytes)
def c2_like_sample():
    return {
        "duration": round(random.uniform(0.5, 2.0), 3),
        "orig_bytes": random.randint(400, 1800),
        "resp_bytes": random.randint(5000, 150000),
        "pkts": random.randint(20, 80),
        "proto_TCP": 1,
        "proto_UDP": 0
    }

i = 0
while True:
    sample = c2_like_sample() if i % 8 == 0 else normal_sample()
    try:
        r = requests.post(API, json=sample, timeout=2)
        print("sent:", sample, " got:", r.json())
        # Send to Elasticsearch
        ES.index(index=INDEX_NAME, document={**sample, "result": r.json()})
    except Exception as e:
        print("API not ready yet:", e)
    i += 1
    time.sleep(2)