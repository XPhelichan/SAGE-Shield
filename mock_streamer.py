import csv
import requests
import time
import os

# 与 README / uvicorn 启动端口保持一致
API_URL = os.environ.get("SAGE_API", "http://127.0.0.1:8001") + "/api/traffic"

# 优先用场景生成器导出的流量镜像；缺失时回退到 IoT-23 边表
_HERE = os.path.dirname(__file__)
CSV_PATH = os.path.join(_HERE, "iot_graph_data", "mock", "traffic.csv")
if not os.path.exists(CSV_PATH):
    CSV_PATH = os.path.join(_HERE, "iot_graph_data", "edges.csv")

def stream_data():
    if not os.path.exists(CSV_PATH):
        print(f"Dataset not found at {CSV_PATH}. Please generate mock data first.")
        return

    print("Starting network traffic streaming simulation to FastAPI...")
    with open(CSV_PATH, 'r') as f:
        reader = csv.DictReader(f)
        count = 0
        for row in reader:
            payload = {
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "src_port": int(row["src_port"]),
                "dst_port": int(row["dst_port"]),
                "proto": row["proto"],
                "duration": float(row["duration"]),
                "orig_bytes": int(row["orig_bytes"]),
                "resp_bytes": int(row["resp_bytes"])
            }
            try:
                # Add tiny delay to simulate real-time traffic and animate charts nicely
                time.sleep(0.01)
                requests.post(API_URL, json=payload)
                count += 1
                if count % 100 == 0:
                    print(f"Streamed {count} edges...")
            except Exception as e:
                print("Failed to connect to backend API. Is uvicorn running?")
                break

    print("Streaming completed.")

if __name__ == "__main__":
    stream_data()
