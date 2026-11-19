"""Flask dashboard for the local ZeroMesh prototype.

    python -m zeromesh.webapp          ->  http://127.0.0.1:5050
"""
from __future__ import annotations

import json
import random
import threading
import time
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory

from . import bench
from .attack import PLANS, run_realtime
from .clock import Clock
from .mesh import Mesh
from .policy import validate_policy
from .topology import FLOWS

STATIC = Path(__file__).parent / "static"
REPO = Path(__file__).resolve().parent.parent


class Runtime:
    """Owns the live mesh plus the background threads that drive it."""

    def __init__(self):
        self.lock = threading.Lock()
        self.stop = threading.Event()
        self.attack_stop = threading.Event()
        self.attack_status = {"running": False}
        self.traffic_on = True
        self.rate_scale = 1.0
        self.bench = {"status": "idle", "result": None}
        self.mesh = None
        self.threads = []
        self.reset()

    def reset(self):
        with self.lock:
            self.stop.set(); self.attack_stop.set()
            for t in self.threads:
                t.join(timeout=2)
            self.stop, self.attack_stop = threading.Event(), threading.Event()
            self.attack_status = {"running": False}
            self.mesh = Mesh(clock=Clock(), svid_ttl=30.0, learn_seconds=25.0)
            self.mesh.detector.start()
            self.threads = [threading.Thread(target=self._traffic, args=(self.mesh, self.stop), daemon=True),
                            threading.Thread(target=self._maintain, args=(self.mesh, self.stop), daemon=True)]
            for t in self.threads:
                t.start()

    def _traffic(self, mesh, stop):
        rng = random.Random()
        total = sum(f[4] for f in FLOWS)
        weights = [f[4] for f in FLOWS]
        while not stop.is_set():
            if not self.traffic_on:
                stop.wait(0.2); continue
            if stop.wait(rng.expovariate(total * self.rate_scale)):
                break
            src, tg, m, tmpl, _ = rng.choices(FLOWS, weights=weights)[0]
            mesh.call(src, tg, m, tmpl.replace("{id}", str(rng.randint(1, 500))))

    def _maintain(self, mesh, stop):
        while not stop.wait(0.5):
            mesh.tick()

    def start_attack(self, key: str) -> bool:
        if self.attack_status.get("running") or key not in PLANS:
            return False
        plan = PLANS[key]()
        self.attack_stop = threading.Event()
        t = threading.Thread(target=run_realtime, args=(self.mesh, plan, self.attack_stop, self.attack_status), daemon=True)
        t.start()
        return True

    def run_bench(self):
        if self.bench["status"] == "running":
            return
        self.bench = {"status": "running", "result": None, "started": time.time()}

        def work():
            try:
                res = bench.run_all(quick=True)
                (REPO / "results").mkdir(exist_ok=True)
                (REPO / "results" / "bench_quick.json").write_text(json.dumps(res, indent=2))
                self.bench = {"status": "done", "result": res}
            except Exception as e:  # pragma: no cover
                self.bench = {"status": "error", "error": str(e), "result": None}
        threading.Thread(target=work, daemon=True).start()


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    rt = Runtime()

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/api/state")
    def state():
        s = rt.mesh.snapshot()
        s["traffic_on"] = rt.traffic_on
        s["attack"] = rt.attack_status
        s["bench_status"] = rt.bench["status"]
        return jsonify(s)

    @app.post("/api/config")
    def config():
        d = request.get_json(force=True)
        m = rt.mesh
        if "zeromesh" in d: m.zeromesh = bool(d["zeromesh"])
        if "detection" in d: m.detection = bool(d["detection"])
        if d.get("scope") in ("identity", "serial"): m.controller.scope = d["scope"]
        if "traffic" in d: rt.traffic_on = bool(d["traffic"])
        return jsonify(ok=True)

    @app.post("/api/attack")
    def attack():
        ok = rt.start_attack(request.get_json(force=True).get("kind", ""))
        return jsonify(ok=ok), (200 if ok else 409)

    @app.post("/api/reinstate")
    def reinstate():
        ident = request.get_json(force=True).get("identity", "")
        with rt.mesh.lock:
            ok = rt.mesh.controller.reinstate(ident)
        return jsonify(ok=ok)

    @app.post("/api/reset")
    def reset():
        rt.reset()
        return jsonify(ok=True)

    @app.route("/api/policy", methods=["GET", "POST"])
    def policy():
        if request.method == "GET":
            return jsonify(rt.mesh.policy_doc)
        try:
            doc = request.get_json(force=True)
            validate_policy(doc)
            rt.mesh.update_policy(doc)
        except Exception as e:
            return jsonify(ok=False, error=str(e)), 400
        return jsonify(ok=True)

    @app.get("/api/rego")
    def rego():
        p = REPO / "policies" / "zeromesh.rego"
        return p.read_text() if p.exists() else ("", 404)

    @app.post("/api/bench")
    def bench_start():
        rt.run_bench()
        return jsonify(ok=True)

    @app.get("/api/bench")
    def bench_get():
        b = dict(rt.bench)
        if b.get("result"):
            b["markdown"] = bench.to_markdown(b["result"])
        return jsonify(b)

    return app


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5050)
    a = ap.parse_args()
    print(f"ZeroMesh dashboard on http://{a.host}:{a.port}")
    create_app().run(host=a.host, port=a.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
