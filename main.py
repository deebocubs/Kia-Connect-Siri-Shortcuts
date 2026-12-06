import os
import hmac
import json
import hashlib
import base64

from dataclasses import asdict
from flask import Flask, request, jsonify
from cryptography.fernet import Fernet
from upstash_redis import Redis
from hyundai_kia_connect_api import VehicleManager
from hyundai_kia_connect_api.ApiImpl import Token, OTPRequest
from hyundai_kia_connect_api.const import OTP_NOTIFY_TYPE

app = Flask(__name__)

redis_client = Redis(
    url=os.environ["KV_REST_API_URL"],
    token=os.environ["KV_REST_API_TOKEN"]
)

TOKEN_KEY = "kia:auth:token"
OTP_KEY = "kia:auth:pending"
OTP_LIMIT_KEY = "kia:auth:rate"


def session_cipher():
    secret = os.environ["SESSION_ENCRYPTION_KEY"]
    key = hashlib.sha256(secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def save_secure(key, data, ttl):
    encrypted = session_cipher().encrypt(
        json.dumps(data).encode()
    ).decode()
    redis_client.set(key, encrypted, ex=ttl)


def load_secure(key):
    value = redis_client.get(key)
    if not value:
        return None
    return json.loads(
        session_cipher().decrypt(value.encode())
    )


def authorized():
    secret = os.environ.get("SECRET_KEY", "")
    supplied = request.headers.get("Authorization", "")
    return len(secret) >= 32 and hmac.compare_digest(
        supplied.encode(), secret.encode()
    )


def make_manager(token=None):
    return VehicleManager(
        region=3,
        brand=1,
        username=os.environ["KIA_USERNAME"],
        password=os.environ["KIA_PASSWORD"],
        pin=os.environ["KIA_PIN"],
        token=token
    )


def save_token(manager):
    if manager.token is None:
        raise RuntimeError("No authentication token")
    save_secure(
        TOKEN_KEY,
        manager.token.to_dict(),
        60 * 60 * 24 * 30
    )


@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "version": "2.0"
    })


@app.route("/auth/start", methods=["POST"])
def auth_start():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 403

    try:
        if not redis_client.set(
            OTP_LIMIT_KEY, "1", nx=True, ex=300
        ):
            return jsonify({
                "error": "Wait five minutes before retrying"
            }), 429

        manager = make_manager()
        result = manager.login()

        if result is True:
            save_token(manager)
            return jsonify({"status": "Authenticated"})

        if not isinstance(result, OTPRequest):
            return jsonify({"error": "Login failed"}), 502

        if not result.has_email:
            return jsonify({
                "error": "Email verification unavailable"
            }), 409

        manager.send_otp(OTP_NOTIFY_TYPE.EMAIL)

        save_secure(
            OTP_KEY,
            asdict(result),
            600
        )

        return jsonify({
            "status": "Verification code requested",
            "method": "email"
        })

    except Exception as e:
        app.logger.error(
            "Auth start error: %s",
            type(e).__name__
        )
        return jsonify({
            "error": "Authentication request failed"
        }), 502


@app.route("/auth/verify", methods=["POST"])
def auth_verify():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 403

    stage = "reading request"

    try:
        body = request.get_json(silent=True) or {}
        code = body.get("code", "")

        if not isinstance(code, str) or not code.isdigit():
            return jsonify({
                "error": "Invalid verification code"
            }), 400

        stage = "loading pending session"
        encrypted = redis_client.getdel(OTP_KEY)

        if not encrypted:
            return jsonify({
                "error": "No pending verification"
            }), 409

        stage = "decrypting session"
        pending = json.loads(
            session_cipher().decrypt(encrypted.encode())
        )

        app.logger.info(
            "Pending session fields: %s",
            sorted(pending.keys())
        )

        stage = "creating vehicle manager"
        manager = make_manager()

        stage = "restoring OTP request"
        manager.otp_request = OTPRequest(**pending)

        stage = "verifying OTP with Kia"
        manager.verify_otp_and_complete_login(code)

        stage = "saving authentication token"
        save_token(manager)

        return jsonify({
            "status": "Authenticated",
            "session_saved": True
        })

    except Exception as e:
        app.logger.error(
            "Verification failed at stage: %s; exception: %s",
            stage,
            type(e).__name__
        )

        return jsonify({
            "error": "Verification failed",
            "stage": stage,
            "exception": type(e).__name__
        }), 502




@app.route("/lock_car", methods=["POST"])
def lock_car():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 403

    try:
        saved = load_secure(TOKEN_KEY)

        if not saved:
            return jsonify({
                "error": "Authentication required"
            }), 409

        manager = make_manager(
            Token.from_dict(saved)
        )

        manager.check_and_refresh_token()
        save_token(manager)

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
        app.logger.error(
            "Kia lock error: %s",
            type(e).__name__
        )

        if type(e).__name__ == "AuthenticationOTPRequired":
            return jsonify({
                "error": "Reauthentication required"
            }), 409

        return jsonify({
            "error": "Kia request failed"
        }), 502
