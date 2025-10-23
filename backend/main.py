from fastapi import FastAPI, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional
from fastapi.middleware.cors import CORSMiddleware
import sqlite3
import time
import os
import requests
from passlib.context import CryptContext
import jwt
from fastapi.security import HTTPBearer
from fastapi import Header

# --- Config ---
DB_PATH = os.path.join(os.path.dirname(__file__), "db.sqlite")
JWT_SECRET = os.environ.get("JWT_SECRET", "CHANGE_THIS_SECRET")
JWT_ALGORITHM = "HS256"
OPENAI_API_KEY = os.environ.get("OPENAI_API_KEY")
OPENAI_URL = "https://api.openai.com/v1/chat/completions"

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer()

def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password_hash TEXT
    )
    """)
    c.execute("""
    CREATE TABLE IF NOT EXISTS time_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT,
        task TEXT,
        start_ts INTEGER,
        end_ts INTEGER
    )
    """)
    c.execute("""
    CREATE TABLE IF NOT EXISTS tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id TEXT,
        title TEXT,
        meta TEXT
    )
    """)
    conn.commit()
    conn.close()

init_db()

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Auth helpers ---
def create_user(username: str, password: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    pw_hash = pwd_context.hash(password)
    try:
        c.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", (username, pw_hash))
        conn.commit()
        uid = c.lastrowid
    except Exception as e:
        conn.close()
        raise HTTPException(status_code=400, detail="User exists or invalid")
    conn.close()
    return uid

def verify_user(username: str, password: str):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, password_hash FROM users WHERE username=?", (username,))
    row = c.fetchone()
    conn.close()
    if not row:
        return None
    uid, pw_hash = row
    if pwd_context.verify(password, pw_hash):
        return uid
    return None

def create_token(user_id: int, username: str):
    payload = {"sub": str(user_id), "username": username, "iat": int(time.time())}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
    return token

def decode_token(token: str):
    try:
        data = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return data
    except Exception:
        return None

def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing auth")
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid auth header")
    token = authorization.split(" ", 1)[1]
    data = decode_token(token)
    if not data:
        raise HTTPException(status_code=401, detail="Invalid token")
    return {"id": data["sub"], "username": data.get("username")}

# --- Models ---
class RegisterRequest(BaseModel):
    username: str
    password: str

class LoginRequest(BaseModel):
    username: str
    password: str

class ChatRequest(BaseModel):
    user_id: Optional[str] = "anon"
    message: str

class TimeAction(BaseModel):
    user_id: Optional[str] = "anon"
    task: Optional[str] = "general"

class BookRequest(BaseModel):
    user_id: Optional[str] = "anon"
    query: str

@app.post("/auth/register")
def register(r: RegisterRequest):
    uid = create_user(r.username, r.password)
    token = create_token(uid, r.username)
    return {"status": "ok", "token": token}

@app.post("/auth/login")
def login(r: LoginRequest):
    uid = verify_user(r.username, r.password)
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_token(uid, r.username)
    return {"status": "ok", "token": token}

@app.post("/api/chat")
def chat(req: ChatRequest, current_user=Depends(get_current_user)):
    # Simple wrapper to OpenAI - if no API key present, return a mock reply
    if not OPENAI_API_KEY:
        return {"reply": "Mock reply (OPENAI_API_KEY not set). You asked: " + req.message}
    headers = {
        "Authorization": f"Bearer {OPENAI_API_KEY}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": "gpt-4o-mini",
        "messages": [
            {"role": "system", "content": "You are Kora, a friendly personal assistant that can schedule tasks, track time, and perform small real-world actions (mocked). Be concise and helpful."},
            {"role": "user", "content": req.message}
        ],
        "max_tokens": 400
    }
    resp = requests.post(OPENAI_URL, headers=headers, json=payload)
    if resp.status_code != 200:
        raise HTTPException(status_code=500, detail=f"OpenAI error: {resp.text}")
    data = resp.json()
    try:
        content = data["choices"][0]["message"]["content"]
    except Exception:
        content = str(data)
    return {"reply": content}

# Time endpoints now require auth
@app.post("/api/time/start")
def time_start(action: TimeAction, current_user=Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    start_ts = int(time.time())
    c.execute("INSERT INTO time_logs (user_id, task, start_ts, end_ts) VALUES (?, ?, ?, NULL)", (current_user["id"], action.task, start_ts))
    conn.commit()
    id = c.lastrowid
    conn.close()
    return {"status": "started", "log_id": id, "start_ts": start_ts}

@app.post("/api/time/stop")
def time_stop(action: TimeAction, current_user=Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    end_ts = int(time.time())
    c.execute("SELECT id, start_ts FROM time_logs WHERE user_id=? AND task=? AND end_ts IS NULL ORDER BY start_ts DESC LIMIT 1", (current_user["id"], action.task))
    row = c.fetchone()
    if not row:
        conn.close()
        raise HTTPException(status_code=400, detail="No active timer found")
    log_id = row[0]
    c.execute("UPDATE time_logs SET end_ts=? WHERE id=?", (end_ts, log_id))
    conn.commit()
    conn.close()
    return {"status": "stopped", "log_id": log_id, "end_ts": end_ts}

@app.get("/api/time/report")
def time_report(current_user=Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, task, start_ts, end_ts FROM time_logs WHERE user_id=?", (current_user["id"],))
    rows = c.fetchall()
    conn.close()
    report = []
    for r in rows:
        id, task, s, e = r
        duration = None
        if e:
            duration = e - s
        report.append({"id": id, "task": task, "start_ts": s, "end_ts": e, "duration": duration})
    return {"report": report}

@app.post("/api/book")
def book(req: BookRequest, current_user=Depends(get_current_user)):
    results = [
        {"id": "r1", "name": f"{req.query} Center A", "price": 500, "distance_km": 1.2},
        {"id": "r2", "name": f"{req.query} Center B", "price": 350, "distance_km": 2.1},
    ]
    return {"results": results, "note": "Mocked; integrate real APIs for production."}

@app.post("/api/book/confirm")
def book_confirm(req: BookRequest, current_user=Depends(get_current_user)):
    return {"status": "booked", "booking_id": "bk_" + str(int(time.time())), "query": req.query}

@app.post("/api/tasks/add")
def add_task(t: BookRequest, current_user=Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("INSERT INTO tasks (user_id, title, meta) VALUES (?, ?, ?)", (current_user["id"], t.query, ""))
    conn.commit()
    id = c.lastrowid
    conn.close()
    return {"status": "ok", "task_id": id}

@app.get("/api/tasks/list")
def list_tasks(current_user=Depends(get_current_user)):
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("SELECT id, title, meta FROM tasks WHERE user_id=?", (current_user["id"],))
    rows = c.fetchall()
    conn.close()
    tasks = [{"id": r[0], "title": r[1], "meta": r[2]} for r in rows]
    return {"tasks": tasks}