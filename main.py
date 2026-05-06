from fastapi import FastAPI, File, UploadFile, Form, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
import time
import random
import os
import json
import asyncio

from threat_intel_engine import (
    generate_threat_bulletin,
    get_initial_bulletins,
    generate_analytics
)

from supabase import create_client
from dotenv import load_dotenv

# =========================
# LOAD ENV VARIABLES
# =========================
load_dotenv()

SUPABASE_URL = os.getenv("SUPABASE_URL")
SUPABASE_KEY = os.getenv("SUPABASE_KEY")

supabase = create_client(SUPABASE_URL, SUPABASE_KEY)

# =========================
# FASTAPI APP
# =========================
app = FastAPI(
    title="TruthShield AI API",
    description="Government-grade AI threat detection backend",
    version="2.0.0"
)

# =========================
# CORS
# =========================
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "https://truthshield-frontend.vercel.app"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# =========================
# ROOT
# =========================
@app.get("/")
def read_root():
    return {
        "status": "System Online",
        "version": "1.0.0"
    }

# =========================
# DEEPFAKE DETECTION
# =========================
@app.post("/api/v1/scan/deepfake")
async def scan_deepfake(file: UploadFile = File(...)):
    time.sleep(2)

    is_fake = random.choice([True, False])
    confidence = round(random.uniform(85.0, 99.9), 1)

    anomalies = []

    if is_fake:
        anomalies = [
            "Facial blending boundary detected",
            "Unnatural eye blink rate (0.2x normal)",
            "Lip-sync audio mismatch (offset: 42ms)",
            "GAN artifacts in background texture"
        ]

    return {
        "filename": file.filename,
        "is_fake": is_fake,
        "confidence": confidence,
        "anomalies": anomalies
    }

# =========================
# IMAGE FORENSICS
# =========================
@app.post("/api/v1/compare/image")
async def compare_image(
    original: UploadFile = File(...),
    suspicious: UploadFile = File(...)
):
    from image_forensics import compare_images

    original_bytes = await original.read()
    suspicious_bytes = await suspicious.read()

    result = compare_images(original_bytes, suspicious_bytes)

    return result

# =========================
# VOICE SCAM DETECTION
# =========================
@app.post("/api/v1/scan/voice")
async def scan_voice(file: UploadFile = File(...)):
    time.sleep(1.5)

    score = random.randint(70, 99)

    return {
        "is_synthetic": score > 50,
        "ai_probability_score": score,
        "artifacts_detected": [
            "Spectral envelope mismatch",
            "Phase inconsistencies"
        ]
    }

# =========================
# PHISHING DETECTION
# =========================
@app.get("/api/v1/scan/phishing")
async def scan_phishing(url: str):

    from phishing_engine import analyze_url

    result = analyze_url(url)

    supabase.table("phishing_scans").insert({
        "url": url,
        "classification": result.get("classification"),
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level"),
        "analysis": result
    }).execute()

    return result

# =========================
# DOCUMENT FORENSICS
# =========================
@app.post("/api/v1/scan/document")
async def scan_document(file: UploadFile = File(...)):
    time.sleep(2)

    return {
        "filename": file.filename,
        "tampered": True,
        "confidence": 98.2,
        "issues": [
            "Font mismatch in DOB field",
            "Digital signature invalid"
        ]
    }

# =========================
# AUTH
# =========================
@app.post("/api/v1/auth/login")
async def login(
    username: str = Form(...),
    password: str = Form(...)
):

    if username.lower() == "admin" and password == "admin":
        return {
            "access_token": "mock-jwt-token-12345",
            "token_type": "bearer"
        }

    elif len(password) > 3:
        return {
            "access_token": f"mock-jwt-{username}",
            "token_type": "bearer"
        }

    else:
        raise HTTPException(
            status_code=401,
            detail="Invalid SOC operator credentials"
        )

# =========================
# LIVE THREAT STREAM
# =========================
@app.websocket("/api/v1/stream/threats")
async def threat_stream(websocket: WebSocket):

    await websocket.accept()

    try:
        initial_payload = {
            "type": "init",
            "bulletins": get_initial_bulletins(4),
            "analytics": generate_analytics()
        }

        await websocket.send_text(json.dumps(initial_payload))

        while True:

            await asyncio.sleep(random.uniform(4.0, 10.0))

            update_payload = {
                "type": "update",
                "new_bulletin": generate_threat_bulletin(),
                "analytics_update": generate_analytics()
            }

            await websocket.send_text(json.dumps(update_payload))

    except WebSocketDisconnect:
        print("Threat intelligence client disconnected")

# =========================
# MAIN
# =========================
if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)