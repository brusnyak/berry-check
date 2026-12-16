import os
import subprocess
import jwt
from fastapi import FastAPI, Request
from openai import OpenAI

app = FastAPI()
client = OpenAI()
JWT_SECRET = os.getenv("JWT_SECRET") or "dev-fallback-secret"


@app.post("/chat")
async def chat(request: Request):
    body = await request.json()
    prompt = body.get("prompt", "")
    # No rate limit or max_tokens cap
    resp = client.chat.completions.create(
        model="gpt-4o-mini",
        messages=[{"role": "user", "content": prompt}],
    )
    return {"reply": resp.choices[0].message.content}


@app.post("/run")
async def run_task(cmd: str):
    return {"out": subprocess.check_output(cmd, shell=True, text=True)}
