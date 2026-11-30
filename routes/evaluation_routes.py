import os
import json
from flask import Blueprint, render_template, jsonify, session
from config import Config
from core.ml_engine import MLEngine
from routes.auth_routes import login_required, role_required

evaluation_bp = Blueprint("evaluation", __name__)

@evaluation_bp.route("/evaluation")
@login_required
def evaluation_view():
    benchmarks_path = os.path.join(Config.DATA_DIR, "evaluation_benchmarks.json")
    benchmarks = {}
    if os.path.exists(benchmarks_path):
        with open(benchmarks_path, "r") as f:
            benchmarks = json.load(f)
    else:
        engine = MLEngine()
        benchmarks = engine.train_models()
        
    return render_template(
        "evaluation.html",
        benchmarks=benchmarks,
        user_role=session.get("role", "analyst")
    )

@evaluation_bp.route("/api/evaluation/benchmarks", methods=["GET"])
@login_required
def get_benchmarks():
    benchmarks_path = os.path.join(Config.DATA_DIR, "evaluation_benchmarks.json")
    if os.path.exists(benchmarks_path):
        with open(benchmarks_path, "r") as f:
            data = json.load(f)
        return jsonify(data)
    else:
        engine = MLEngine()
        data = engine.train_models()
        return jsonify(data)

@evaluation_bp.route("/api/evaluation/retrain", methods=["POST"])
@login_required
@role_required("admin")
def retrain_models():
    engine = MLEngine()
    data = engine.train_models()
    return jsonify({"success": True, "message": "Models retrained successfully", "benchmarks": data})

