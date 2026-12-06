
import os
import hmac
import json
import hashlib
import base64
import traceback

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


def make_manager(token=None, device_id=None):
    manager = VehicleManager(
        region=3,
        brand=1,
        username=os.environ["KIA_USERNAME"],
        password=os.environ["KIA_PASSWORD"],
        pin=os.environ["KIA_PIN"],
        token=token
    )

    if device_id:
        manager.api.device_id = device_id

    elif token is not None and token.device_id:
        manager.api.device_id = token.device_id

    return manager


def save_token(manager):
    if manager.token is None:
        raise RuntimeError("No authentication token")

    save_secure(
        TOKEN_KEY,
        manager.token.to_dict(),
        60 * 60 * 24 * 30
    )


def log_safe_error(label, stage, error):
    frames = [
        {
            "file": os.path.basename(frame.filename),
            "function": frame.name,
            "line": frame.lineno
        }
        for frame in traceback.extract_tb(
            error.__traceback__
        )
    ]

    app.logger.error(
        "%s; stage: %s; exception: %s; location: %s",
        label,
        stage,
        type(error).__name__,
        json.dumps(frames)
    )


@app.route("/", methods=["GET"])
def health():
    return jsonify({
        "status": "online",
        "version": "2.2"
    })


@app.route("/auth/start", methods=["POST"])
def auth_start():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 403

    stage = "checking rate limit"

    try:
        if not redis_client.set(
            OTP_LIMIT_KEY, "1", nx=True, ex=300
        ):
            return jsonify({
                "error": "Wait five minutes before retrying"
            }), 429

        stage = "creating vehicle manager"
        manager = make_manager()

        stage = "logging into Kia"
        result = manager.login()

        if result is True:
            stage = "saving authentication token"
            save_token(manager)

            redis_client.delete(OTP_KEY)

            return jsonify({
                "status": "Authenticated"
            })

        if not isinstance(result, OTPRequest):
            return jsonify({
                "error": "Login failed"
            }), 502

        if not result.has_email:
            return jsonify({
                "error": "Email verification unavailable"
            }), 409

        stage = "capturing original device identity"

        device_id = manager.api.device_id

        if not isinstance(device_id, str) or not device_id:
            raise RuntimeError("Missing device identity")

        stage = "requesting email verification code"
        manager.send_otp(OTP_NOTIFY_TYPE.EMAIL)

        stage = "saving pending authentication session"

        save_secure(
            OTP_KEY,
            {
                "otp_request": asdict(manager.otp_request),
                "device_id": device_id
            },
            600
        )

        app.logger.info(
            "Pending authentication session and device identity saved"
        )

        return jsonify({
            "status": "Verification code requested",
            "method": "email"
        })

    except Exception as e:
        log_safe_error(
            "Authentication request failed",
            stage,
            e
        )

        return jsonify({
            "error": "Authentication request failed",
            "stage": stage,
            "exception": type(e).__name__
        }), 502


@app.route("/auth/verify", methods=["POST"])
def auth_verify():
    if not authorized():
        return jsonify({"error": "Unauthorized"}), 403

    stage = "reading request"

    try:
        body = request.get_json(silent=True)

        if not isinstance(body, dict):
            return jsonify({
                "error": "Invalid JSON request"
            }), 400

        code = body.get("code", "")

        if not isinstance(code, str):
            return jsonify({
                "error": "Verification code must be text"
            }), 400

        code = code.strip()

        if (
            len(code) != 6
            or not code.isascii()
            or not code.isdigit()
        ):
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

        stage = "validating pending session"

        if (
            not isinstance(pending.get("device_id"), str)
            or not pending.get("device_id")
            or not isinstance(pending.get("otp_request"), dict)
        ):
            return jsonify({
                "error": "Outdated or invalid pending session",
                "action": "Request a fresh verification code"
            }), 409

        stage = "restoring original device identity"

        manager = make_manager(
            device_id=pending["device_id"]
        )

        if manager.api.device_id != pending["device_id"]:
            raise RuntimeError("Device identity restoration failed")

        app.logger.info(
            "Original device identity restored successfully"
        )

        stage = "restoring OTP request"

        manager.otp_request = OTPRequest(
            **pending["otp_request"]
        )

        app.logger.info(
            "OTP request reconstructed successfully"
        )

        stage = "verifying OTP with Kia"

        manager.verify_otp_and_complete_login(code)

        app.logger.info(
            "Kia OTP verification returned successfully"
        )

        stage = "validating authentication token"

        if manager.token is None:
            raise RuntimeError("Kia returned no authentication token")

        if not manager.token.access_token:
            raise RuntimeError("Kia returned no access token")

        stage = "saving authentication token"

        save_token(manager)

        app.logger.info(
            "Authentication token saved successfully"
        )

        return jsonify({
            "status": "Authenticated",
            "session_saved": True
        })

    except Exception as e:
        log_safe_error(
            "Verification failed",
            stage,
            e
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

    stage = "loading authentication token"

    try:
        saved = load_secure(TOKEN_KEY)

        if not saved:
            return jsonify({
                "error": "Authentication required"
            }), 409

        stage = "restoring vehicle manager"

        manager = make_manager(
            Token.from_dict(saved)
        )

        stage = "checking authentication token"

        manager.check_and_refresh_token()

        stage = "saving authentication token"

        save_token(manager)

        stage = "retrieving vehicle information"

        manager.update_all_vehicles_with_cached_state()

        stage = "selecting vehicle"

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

        stage = "submitting lock command"

        manager.lock(vehicle_id)

        stage = "saving updated authentication token"

        save_token(manager)

        return jsonify({
            "status": "Lock command submitted",
            "confirmed": False
        }), 202

    except Exception as e:
        log_safe_error(
            "Kia lock error",
            stage,
            e
        )

        if type(e).__name__ == "AuthenticationOTPRequired":
            return jsonify({
                "error": "Reauthentication required"
            }), 409

        return jsonify({
            "error": "Kia request failed",
            "stage": stage,
            "exception": type(e).__name__
        }), 502
