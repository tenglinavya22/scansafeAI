import os
import re
import uuid
import socket
import ipaddress
import tempfile
import subprocess

import numpy as np
import librosa

import imageio_ffmpeg

from flask import Flask, render_template, request, redirect, url_for, flash

app = Flask(__name__)
app.secret_key = "safescan-secret-key"
app.config["MAX_CONTENT_LENGTH"] = 15 * 1024 * 1024

UPLOAD_FOLDER = "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

IMAGE_TYPES = {"png", "jpg", "jpeg", "webp"}
AUDIO_TYPES = {"mp3", "wav", "m4a", "ogg", "flac"}


history = []

SUSPICIOUS_WORDS = [
    "verify your account",
    "account blocked",
    "send otp",
    "share otp",
    "upi pin",
    "bank details",
    "claim your prize",
    "free money",
    "pay immediately",
    "password",
    "kyc update",
    "limited time",
    "lottery",
    "gift card",
    "investment guaranteed",
    "click here"
]


def allowed_file(filename, extensions):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in extensions
    )


def save_history(category, result):
    history.insert(0, {
        "category": category,
        "result": result
    })
    del history[10:]


def examine_message(text):
    matches = [
        word for word in SUSPICIOUS_WORDS
        if word in text.lower()
    ]

    links = re.findall(
        r"https?://[^\s]+|www\.[^\s]+",
        text
    )

    if matches or links:
        status = "Potentially Suspicious"
    else:
        status = "No Listed Warning Signs Found"

    return {
        "status": status,
        "text": text,
        "matches": matches,
        "links": links
    }


@app.route("/")
def dashboard():
    return render_template(
        "index.html",
        page="dashboard",
        history=history,
        result=None
    )


@app.route("/messages", methods=["GET", "POST"])
def messages():
    result = None

    if request.method == "POST":
        file = request.files.get("screenshot")
        text = request.form.get("extracted_text", "").strip()

        if not file or not file.filename:
            flash("Please select a screenshot.")
        elif not text:
            flash("Could not extract text. Please try again.")
        else:
            result = examine_message(text)
            save_history(
                "Message Screenshot",
                result["status"]
            )

    return render_template(
        "index.html",
        page="messages",
        history=history,
        result=result
    )
def create_website_alert(flags):

    warning_count = len(flags)

    if warning_count >= 3:
        level = "HIGH RISK"
        color = "red"
        status = "High Risk"
        title = "🚨 STOP! MULTIPLE WARNING SIGNS FOUND"
        message = (
            "This website has several unusual characteristics. "
            "It may be unsafe. Do not enter your bank details, "
            "password or OTP."
        )

    elif warning_count >= 1:
        level = "CAUTION"
        color = "orange"
        status = "Needs Caution"
        title = "⚠️ BE CAREFUL! CHECK THIS WEBSITE"
        message = (
            "We found something unusual about this website. "
            "Please verify it before sharing personal information."
        )

    else:
        level = "NO MAJOR WARNING SIGNS"
        color = "green"
        status = "No Major Warning Signs"
        title = "✅ NO MAJOR WARNING SIGNS FOUND"
        message = (
            "Our basic checks did not find major warning signs. "
            "This does not guarantee that the website is safe."
        )

    if not flags:
        details = [
            "No basic warning indicators were detected."
        ]
    else:
        details = flags

    return {
        "status": status,
        "risk": level,
        "risk_level": level,
        "risk_color": color,
        "alert_title": title,
        "alert_message": message,
        "details": details,
        "warning_flags": details
    }
@app.route("/websites", methods=["GET", "POST"])
def websites():
    result = None

    if request.method == "POST":
        url = request.form.get("url", "").strip()

        if not url:
            flash("Please enter a website URL.")
            return redirect(url_for("websites"))

        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        from urllib.parse import urlparse

        parsed = urlparse(url)
        warnings = []

        if not parsed.hostname:
            warnings.append("Invalid website address.")

        else:
            host = parsed.hostname.lower()

            if parsed.scheme != "https":
                warnings.append("Website does not use HTTPS.")

            if len(host) > 50:
                warnings.append("Unusually long domain name.")

            if host.count("-") >= 3:
                warnings.append("Domain contains several hyphens.")

            if host.count(".") >= 4:
                warnings.append("Domain has many subdomains.")

            try:
                ipaddress.ip_address(host)
                warnings.append(
                    "Website uses an IP address instead of a domain."
                )
            except ValueError:
                pass

            try:
                addresses = socket.getaddrinfo(
                    host, None, type=socket.SOCK_STREAM
                )

                private_found = any(
                    not ipaddress.ip_address(
                        item[4][0]
                    ).is_global
                    for item in addresses
                )

                if private_found:
                    warnings.append(
                        "Domain resolves to a private or non-public address."
                    )

            except socket.gaierror:
                warnings.append("Domain could not be resolved.")

        result = create_website_alert(warnings)

        save_history("Website", result["status"])

    return render_template(
        "index.html",
        page="websites",
        history=history,
        result=result
    )

def examine_audio(path):
    ffmpeg = imageio_ffmpeg.get_ffmpeg_exe()
    wav_path = None

    try:
        with tempfile.NamedTemporaryFile(
            suffix=".wav", delete=False
        ) as temp:
            wav_path = temp.name

        subprocess.run(
            [
                ffmpeg, "-y", "-i", path,
                "-vn", "-ac", "1",
                "-ar", "22050", wav_path
            ],
            capture_output=True,
            check=True,
            timeout=90
        )

        audio, sr = librosa.load(
            wav_path,
            sr=22050,
            mono=True
        )

        if len(audio) < sr:
            return {
                "status": "Inconclusive",
                "details": ["Audio must be at least one second long."]
            }

        rms = librosa.feature.rms(y=audio)[0]
        flatness = librosa.feature.spectral_flatness(y=audio)[0]
        centroid = librosa.feature.spectral_centroid(
            y=audio, sr=sr
        )[0]

        return {
            "status": "Authenticity Not Determined",
            "details": [
                f"Duration: {len(audio) / sr:.2f} seconds",
                f"Average volume: {np.mean(rms):.5f}",
                f"Volume variation: {np.std(rms):.5f}",
                f"Spectral flatness: {np.mean(flatness):.5f}",
                f"Average frequency centroid: {np.mean(centroid):.2f} Hz",
                "Audio signal measurements completed."
            ]
        }

    finally:
        if wav_path and os.path.exists(wav_path):
            os.remove(wav_path)


@app.route("/audio", methods=["GET", "POST"])
def audio():
    result = None

    if request.method == "POST":
        file = request.files.get("audio")

        if not file or not file.filename:
            flash("Please select an audio recording.")
            return redirect(url_for("audio"))

        if not allowed_file(file.filename, AUDIO_TYPES):
            flash("Use MP3, WAV, M4A, OGG or FLAC.")
            return redirect(url_for("audio"))

        extension = file.filename.rsplit(".", 1)[1].lower()
        path = os.path.join(
            UPLOAD_FOLDER,
            uuid.uuid4().hex + "." + extension
        )

        try:
            file.save(path)
            result = examine_audio(path)
            save_history("Audio", result["status"])

        except Exception as error:
            flash("Audio error: " + str(error))

        finally:
            if os.path.exists(path):
                os.remove(path)

    return render_template(
        "index.html",
        page="audio",
        history=history,
        result=result
    )


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )