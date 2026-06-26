from flask import Flask, request, jsonify, render_template
from waf.detector import detect_attack
from waf.logger import log_attack
from waf.blacklist import is_blacklisted
from waf.headers import secure_headers
from waf.jwt_check import verify_token
from waf.limiter import init_limiter
from user_agents import parse

app = Flask(__name__)

limiter = init_limiter(app)

@app.after_request
def apply_headers(response):
    return secure_headers(response)

@app.route("/")
def home():

    ip = request.remote_addr

    if is_blacklisted(ip):
        return "Blocked IP", 403

    user_input = request.args.get("input", "")

    attack = detect_attack(user_input)

    if attack:

        log_attack(ip, attack, user_input)

        return jsonify({
            "status": "blocked",
            "attack": attack,
            "ip": ip
        }), 403

    return jsonify({
        "status": "allowed",
        "message": "Safe Request"
    })

@app.route("/api/data")
def api_data():

    token = request.headers.get("Authorization")

    if not token:
        return jsonify({"error": "Missing Token"}), 401

    token = token.replace("Bearer ", "")

    if not verify_token(token):
        return jsonify({"error": "Invalid Token"}), 401

    return jsonify({
        "data": "Protected API Access Granted"
    })

@app.route("/dashboard")
def dashboard():

    with open("logs/attacks.log", "r") as file:
        logs = file.read()

    return render_template("dashboard.html", logs=logs)

@app.route("/device")
def device_info():

    ua_string = request.headers.get("User-Agent")
    user_agent = parse(ua_string)

    return jsonify({
        "browser": user_agent.browser.family,
        "os": user_agent.os.family,
        "device": user_agent.device.family
    })

if __name__ == "__main__":
    app.run(debug=True)