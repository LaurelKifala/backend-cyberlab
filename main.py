from fastapi import FastAPI, HTTPException, Depends, Header, Request
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel
from typing import Optional, List, Any
from datetime import datetime, timedelta
import bcrypt, jwt, uuid

JWT_SECRET = "CHANGE_THIS_SECRET_IN_PROD"
JWT_ALGO = "HS256"
JWT_EXPIRE_MINUTES = 60*8

app = FastAPI(title="CyberLab Backend (stub)", version="1.0.0", description="Stub backend for CyberLab - FastAPI")

# -----------------------
# In-memory stores (stubs)
# -----------------------
users = {}  # username -> {id, username, password_hash, is_worker}
labs = [
    {"id":"lab-1","name":"CyberLab Production","description":"Lab principal","createdAt":datetime.utcnow().isoformat()},
    {"id":"lab-2","name":"Training Lab","description":"Entrainement","createdAt":datetime.utcnow().isoformat()}
]
lab_vms = {
    "lab-1": [
        {"name":"web-01","state":"running","ip":"10.0.1.10"},
        {"name":"db-01","state":"stopped","ip":None},
        {"name":"jump-01","state":"running","ip":"10.0.1.5"},
    ],
    "lab-2": [
        {"name":"student-01","state":"running","ip":"10.1.0.3"},
        {"name":"student-02","state":"paused","ip":None},
    ]
}

vm_blueprints = []
networks = []
golden_images = []
calendar_events = []

# -----------------------
# Schemas
# -----------------------
class RegisterIn(BaseModel):
    username: str
    password: str
    isWorker: Optional[bool] = False

class LoginOut(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int

class UserOut(BaseModel):
    id: str
    username: str
    isWorker: bool

class VMItem(BaseModel):
    name: Optional[str]
    state: Optional[str]
    ip: Optional[str]

class LabStatusOut(BaseModel):
    labId: str
    vms: List[VMItem]

class ConsoleTokenOut(BaseModel):
    url: str
    token: str
    expiresAt: str

# -----------------------
# Auth helpers
# -----------------------
def create_token(username: str, is_worker: bool):
    exp = datetime.utcnow() + timedelta(minutes=JWT_EXPIRE_MINUTES)
    payload = {"sub": username, "isWorker": bool(is_worker), "exp": exp.timestamp()}
    token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGO)
    return token, int(JWT_EXPIRE_MINUTES*60)

def decode_token(token: str):
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGO])
        return payload
    except Exception:
        return None

def get_current_user(authorization: Optional[str] = Header(None)):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid Authorization header")
    token = authorization.split(" ",1)[1]
    payload = decode_token(token)
    if not payload:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    username = payload.get("sub")
    u = users.get(username)
    if not u:
        raise HTTPException(status_code=401, detail="User not found")
    return u

# -----------------------
# Normalize PS output
# -----------------------
def normalize_ps_output(ps_input: Any):
    # If already a list/dict, normalize directly
    if isinstance(ps_input, list):
        vms = []
        for item in ps_input:
            vms.append({
                "name": item.get("name") or item.get("Name") or item.get("Nom"),
                "state": (item.get("state") or item.get("State") or item.get("Status") or "unknown").lower(),
                "ip": item.get("ip") or item.get("IP") or item.get("Addr") or None
            })
        return {"vms": vms, "raw": ps_input}
    if isinstance(ps_input, dict):
        # single object
        item = ps_input
        vms = [{
            "name": item.get("name") or item.get("Name") or item.get("Nom"),
            "state": (item.get("state") or item.get("State") or item.get("Status") or "unknown").lower(),
            "ip": item.get("ip") or item.get("IP") or item.get("Addr") or None
        }]
        return {"vms": vms, "raw": ps_input}
    # treat as text
    text = (str(ps_input) if ps_input is not None else "").strip()
    if text == "":
        return {"vms": [], "raw": text}
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    objects = []
    current = {}
    saw_kv = False
    for line in lines:
        import re
        m = re.match(r'^([^:]+)\s*:\s*(.+)$', line)
        if m:
            saw_kv = True
            key = m.group(1).strip()
            val = m.group(2).strip()
            if re.search(r'name|nom|name', key, re.I) and current.get("name"):
                objects.append(current)
                current = {}
            if re.search(r'name|nom|name', key, re.I):
                current["name"] = val
            elif re.search(r'state|status|etat', key, re.I):
                current["state"] = val.lower()
            elif re.search(r'ip|addr|adresse', key, re.I):
                current["ip"] = val
            else:
                current[key] = val
        else:
            # try row format "name state ip"
            parts = line.split()
            if not saw_kv and 2 <= len(parts) <= 6:
                name = parts[0]
                state = parts[1]
                ip = None
                for p in parts:
                    if re.match(r'\d+\.\d+\.\d+\.\d+', p):
                        ip = p
                        break
                objects.append({"name": name, "state": state.lower(), "ip": ip})
            else:
                if current:
                    objects.append(current)
                    current = {}
                objects.append({"rawLine": line})
    if current:
        objects.append(current)
    # map objects to vms
    vms = []
    for o in objects:
        if "name" in o or "rawLine" in o:
            vms.append({
                "name": o.get("name") or o.get("Name") or o.get("Nom") or o.get("rawLine"),
                "state": (o.get("state") or o.get("Status") or "unknown").lower(),
                "ip": o.get("ip") or o.get("IP") or None
            })
    return {"vms": vms, "raw": text}

# -----------------------
# Routes
# -----------------------
@app.post("/auth/register", response_model=UserOut, status_code=201)
async def register(payload: RegisterIn):
    if payload.username in users:
        raise HTTPException(status_code=400, detail="User exists")
    pw_hash = bcrypt.hashpw(payload.password.encode(), bcrypt.gensalt()).decode()
    uid = str(uuid.uuid4())
    users[payload.username] = {"id": uid, "username": payload.username, "password_hash": pw_hash, "isWorker": bool(payload.isWorker)}
    return {"id": uid, "username": payload.username, "isWorker": bool(payload.isWorker)}

@app.post("/auth/login", response_model=LoginOut)
async def login(form: OAuth2PasswordRequestForm = Depends()):
    username = form.username
    password = form.password
    u = users.get(username)
    if not u:
        raise HTTPException(status_code=400, detail="Invalid credentials")
    if not bcrypt.checkpw(password.encode(), u["password_hash"].encode()):
        raise HTTPException(status_code=400, detail="Invalid credentials")
    token, expires = create_token(username, u["isWorker"])
    return {"access_token": token, "expires_in": expires}

@app.get("/users/me", response_model=UserOut)
async def me(current=Depends(get_current_user)):
    return {"id": current["id"], "username": current["username"], "isWorker": current["isWorker"]}

# CRUD generator for modules (list, create, update, delete->suspend)
def create_crud(base_path: str, store: list):
    @app.get(base_path)
    async def list_items(current=Depends(get_current_user)):
        return store

    @app.post(base_path, status_code=201)
    async def create_item(payload: dict, current=Depends(get_current_user)):
        if not current["isWorker"]:
            raise HTTPException(status_code=403, detail="Requires worker role")
        item = {"id": str(uuid.uuid4()), **payload, "createdAt": datetime.utcnow().isoformat()}
        store.append(item)
        return item

    @app.put(f"{base_path}/{{item_id}}")
    async def update_item(item_id: str, payload: dict, current=Depends(get_current_user)):
        if not current["isWorker"]:
            raise HTTPException(status_code=403, detail="Requires worker role")
        for i, it in enumerate(store):
            if it.get("id") == item_id:
                store[i] = {**it, **payload, "updatedAt": datetime.utcnow().isoformat()}
                return store[i]
        raise HTTPException(status_code=404, detail="Not found")

    @app.delete(f"{base_path}/{{item_id}}")
    async def delete_item(item_id: str, current=Depends(get_current_user)):
        if not current["isWorker"]:
            raise HTTPException(status_code=403, detail="Requires worker role")
        for it in store:
            if it.get("id") == item_id:
                it["suspended"] = True
                it["suspendedAt"] = datetime.utcnow().isoformat()
                return {"ok": True, "suspended": True, "id": item_id}
        raise HTTPException(status_code=404, detail="Not found")

create_crud("/vm-blueprints", vm_blueprints)
create_crud("/networks", networks)
create_crud("/golden-images", golden_images)
create_crud("/calendar", calendar_events)

@app.get("/labs")
async def list_labs(current=Depends(get_current_user)):
    return labs

@app.get("/labs/{lab_id}/status", response_model=LabStatusOut)
async def lab_status(lab_id: str, current=Depends(get_current_user)):
    vms = lab_vms.get(lab_id)
    if vms:
        normalized = normalize_ps_output(vms)
        return {"labId": lab_id, "vms": normalized["vms"]}
    sample = """Name : sample-vm-1
State : running
IP : 192.168.50.10

Name : sample-vm-2
State : stopped
IP :
"""
    normalized = normalize_ps_output(sample)
    return {"labId": lab_id, "vms": normalized["vms"]}

@app.post("/labs/{lab_id}/vm/{vm}/console-token", response_model=ConsoleTokenOut)
async def console_token(lab_id: str, vm: str, current=Depends(get_current_user)):
    if not current["isWorker"]:
        raise HTTPException(status_code=403, detail="Requires worker role")
    token = str(uuid.uuid4())
    expires = (datetime.utcnow() + timedelta(minutes=15)).isoformat()
    url = f"https://console.cyberlab.example/labs/{lab_id}/vm/{vm}/console?token={token}"
    return {"url": url, "token": token, "expiresAt": expires}

@app.post("/normalize-ps")
async def normalize_endpoint(payload: dict = None, current=Depends(get_current_user)):
    # accept {"text":"..."} or {"ps": ...} or direct array/object
    if payload is None:
        payload = {}
    input_data = payload.get("text") or payload.get("ps") or payload
    result = normalize_ps_output(input_data)
    return result

@app.get("/health")
async def health():
    return {"status":"ok","ts":datetime.utcnow().isoformat()}
