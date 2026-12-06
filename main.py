import os

import hmac

from flask import Flask, request, jsonify

from hyundai_kia_connect_api import VehicleManager

app = Flask(__name__)
app.logger.warning("Kia library version: %s", __import__("importlib.metadata", fromlist=["version"]).version("hyundai-kia-connect-api"))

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
