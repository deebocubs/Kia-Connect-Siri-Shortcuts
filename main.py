import os

import hmac

import json

import hashlib

import base64
import inspect
from cryptography.fernet import Fernet

from upstash_redis import Redis

from flask import Flask, request, jsonify

from hyundai_kia_connect_api import VehicleManager
from hyundai_kia_connect_api.const import OTP_NOTIFY_TYPE

app = Flask(__name__)
redis_client = Redis(
    url=os.environ["KV_REST_API_URL"],
    token=os.environ["KV_REST_API_TOKEN"]
)
def session_cipher():
    secret = os.environ["SESSION_ENCRYPTION_KEY"]
    key = hashlib.sha256(secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))
app.logger.warning("Kia library version: %s", __import__("importlib.metadata", fromlist=["version"]).version("hyundai-kia-connect-api"))
from hyundai_kia_connect_api.ApiImpl import Token, OTPRequest

app.logger.warning("Token source:\n%s", inspect.getsource(Token))
app.logger.warning("OTPRequest source:\n%s", inspect.getsource(OTPRequest))
app.logger.warning("OTP options: %s", list(OTP_NOTIFY_TYPE))
for name in ("__init__", "login", "send_otp",
             "verify_otp_and_complete_login",
             "check_and_refresh_token"):
    app.logger.warning(
        "%s source:\n%s",
        name,
        inspect.getsource(getattr(VehicleManager, name))
    )
app.logger.warning(
    "Manager methods: %s",
    [name for name in dir(VehicleManager)
     if any(word in name.lower() for word in
            ("token", "session", "login", "otp"))]
)
for name in ("login", "send_otp", "verify_otp_and_complete_login", "check_and_refresh_token"):
    method = getattr(VehicleManager, name, None)
    app.logger.warning(
        "%s: %s", name,
        inspect.signature(method) if method else "Unavailable"
    )
@app.route("/", methods=["GET"])

def health():

    return jsonify({"status": "online"})

@app.route("/lock_car", methods=["POST"])

def lock_car():

    secret = os.environ.get("SECRET_KEY", "")

    supplied = request.headers.get("Authorization", "")

    if len(secret) < 32:

        return jsonify({"error": "Not configured"}), 503

    if not hmac.compare_digest(

        supplied.encode(), secret.encode()

    ):

        return jsonify({"error": "Unauthorized"}), 403

    try:

        manager = VehicleManager(

            region=3,

            brand=1,

            username=os.environ["KIA_USERNAME"],

            password=os.environ["KIA_PASSWORD"],

            pin=os.environ["KIA_PIN"]

        )

        manager.check_and_refresh_token()

        manager.update_all_vehicles_with_cached_state()

        vehicle_id = os.environ.get("VEHICLE_ID")

        if not vehicle_id:

            if len(manager.vehicles) != 1:

                return jsonify({

                    "error": "Vehicle selection required"

                }), 409

            vehicle_id = next(iter(manager.vehicles))

        if vehicle_id not in manager.vehicles:

            return jsonify({

                "error": "Vehicle not found"

            }), 404

        manager.lock(vehicle_id)

        return jsonify({

            "status": "Lock command submitted",

            "confirmed": False

        }), 202

    except Exception as e:
        app.logger.error("Kia error type: %s", type(e).__name__)
        return jsonify({
            "error": "Kia request failed"
        }), 502
