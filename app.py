import sqlite3
import hashlib
import re
import os
from flask import Flask, request, jsonify, render_template_string
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import base64

app = Flask(__name__)

SECRET_KEY = b"CodeAlpha2026Key"  # 16 bytes

def encrypt_data(text):
    cipher = AES.new(SECRET_KEY, AES.MODE_CBC)
    ct = cipher.encrypt(pad(text.encode(), AES.block_size))
    iv = base64.b64encode(cipher.iv).decode()
    ct = base64.b64encode(ct).decode()
    return iv + ":" + ct

def decrypt_data(encrypted):
    iv, ct = encrypted.split(":")
    iv = base64.b64decode(iv)
    ct = base64.b64decode(ct)
    cipher = AES.new(SECRET_KEY, AES.MODE_CBC, iv)
    return unpad(cipher.decrypt(ct), AES.block_size).decode()

def detect_sql_injection(text):
    patterns = [
        r"(\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b|\bDROP\b|\bUNION\b)",
        r"(--|;|/\*|\*/|xp_)",
        r"(\bOR\b\s+\d+=\d+|\bAND\b\s+\d+=\d+)",
        r"(\'|\")(\s)*(or|and|union|select)",
    ]
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return True
    return False

def init_db():
    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY,
        username TEXT UNIQUE,
        password TEXT,
        created_at TEXT
    )""")
    conn.commit()
    conn.close()

PAGE = """
<!DOCTYPE html>
<html>
<head><title>Secure Login System</title>
<style>
*{margin:0;padding:0;box-sizing:border-box}
body{background:#0F172A;font-family:sans-serif;display:flex;
justify-content:center;align-items:center;min-height:100vh}
.box{background:#1E293B;padding:32px;border-radius:12px;width:420px}
h2{color:white;text-align:center;margin-bottom:8px;font-size:20px}
p{color:#64748B;text-align:center;font-size:12px;margin-bottom:24px}
.tabs{display:flex;gap:8px;margin-bottom:20px}
.tab{flex:1;padding:10px;background:#334155;border:none;
color:#94A3B8;border-radius:8px;cursor:pointer;font-size:14px}
.tab.active{background:#1D4ED8;color:white}
input{width:100%;background:#0F172A;border:1px solid #334155;
border-radius:8px;padding:12px;color:white;font-size:14px;
outline:none;margin-bottom:12px}
input:focus{border-color:#1D4ED8}
button{width:100%;background:#1D4ED8;border:none;border-radius:8px;
padding:12px;color:white;font-size:14px;cursor:pointer;margin-top:4px}
button:hover{background:#1E40AF}
.msg{padding:10px;border-radius:6px;font-size:13px;
margin-top:12px;text-align:center;display:none}
.success{background:#0D4A1A;color:#3FB950}
.error{background:#4D1B1B;color:#F85149}
.warning{background:#3D2800;color:#F0883E}
.logs{margin-top:16px;max-height:150px;overflow-y:auto}
.log{padding:6px 10px;border-radius:4px;font-size:11px;
margin-bottom:4px;font-family:monospace}
</style></head>
<body>
<div class="box">
<h2>Secure Cloud Login</h2>
<p>AES-256 Encrypted | SQL Injection Protected</p>
<div class="tabs">
<button class="tab active" onclick="show('login')">Login</button>
<button class="tab" onclick="show('register')">Register</button>
</div>
<div id="login">
<input id="lu" placeholder="Username" oninput="check('lu')">
<input id="lp" type="password" placeholder="Password" oninput="check('lp')">
<button onclick="login()">Login Securely</button>
</div>
<div id="register" style="display:none">
<input id="ru" placeholder="Choose Username" oninput="check('ru')">
<input id="rp" type="password" placeholder="Choose Password" oninput="check('rp')">
<button onclick="register()">Register Securely</button>
</div>
<div id="msg" class="msg"></div>
<div class="logs" id="logs"></div>
</div>
<script>
function show(t){
document.getElementById("login").style.display=t==="login"?"block":"none";
document.getElementById("register").style.display=t==="register"?"block":"none";
document.querySelectorAll(".tab").forEach((b,i)=>{
b.className="tab"+(( t==="login"&&i===0)||(t==="register"&&i===1)?" active":"");
});
}
function addLog(text,type){
var l=document.getElementById("logs");
var d=document.createElement("div");
d.className="log "+type;
d.textContent=new Date().toLocaleTimeString()+" | "+text;
l.insertBefore(d,l.firstChild);
}
function showMsg(text,type){
var m=document.getElementById("msg");
m.textContent=text;m.className="msg "+type;m.style.display="block";
setTimeout(()=>m.style.display="none",4000);
}
function check(id){
var val=document.getElementById(id).value;
var sqli=["\'","\"","--",";","OR","AND","UNION","SELECT","DROP"];
for(var p of sqli){
if(val.toUpperCase().includes(p)){
showMsg("SQL Injection Detected! Attack blocked.","warning");
addLog("BLOCKED: SQL injection attempt in input field","warning");
document.getElementById(id).value="";
return;
}
}
}
async function login(){
var u=document.getElementById("lu").value.trim();
var p=document.getElementById("lp").value.trim();
if(!u||!p){showMsg("Fill all fields!","error");return;}
var r=await fetch("/login",{method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify({username:u,password:p})});
var d=await r.json();
showMsg(d.message,d.status);
addLog(d.log,""+d.status);
}
async function register(){
var u=document.getElementById("ru").value.trim();
var p=document.getElementById("rp").value.trim();
if(!u||!p){showMsg("Fill all fields!","error");return;}
var r=await fetch("/register",{method:"POST",
headers:{"Content-Type":"application/json"},
body:JSON.stringify({username:u,password:p})});
var d=await r.json();
showMsg(d.message,d.status);
addLog(d.log,d.status);
}
</script>
</body>
</html>
"""

@app.route("/")
def home():
    return render_template_string(PAGE)

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")

    if detect_sql_injection(username) or detect_sql_injection(password):
        return jsonify({
            "message": "SQL Injection detected! Blocked.",
            "status": "warning",
            "log": "BLOCKED: SQL injection in register attempt"
        })

    encrypted_pass = encrypt_data(password)

    try:
        conn = sqlite3.connect("users.db")
        c = conn.cursor()
        c.execute("INSERT INTO users (username, password, created_at) VALUES (?, ?, datetime('now'))",
                  (username, encrypted_pass))
        conn.commit()
        conn.close()
        return jsonify({
            "message": "Registered! Password encrypted with AES-256.",
            "status": "success",
            "log": "SUCCESS: User registered - " + username
        })
    except sqlite3.IntegrityError:
        return jsonify({
            "message": "Username already exists.",
            "status": "error",
            "log": "ERROR: Duplicate username - " + username
        })

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json()
    username = data.get("username", "")
    password = data.get("password", "")

    if detect_sql_injection(username) or detect_sql_injection(password):
        return jsonify({
            "message": "SQL Injection detected! Login blocked.",
            "status": "warning",
            "log": "BLOCKED: SQL injection in login attempt"
        })

    conn = sqlite3.connect("users.db")
    c = conn.cursor()
    c.execute("SELECT password FROM users WHERE username = ?", (username,))
    row = c.fetchone()
    conn.close()

    if not row:
        return jsonify({
            "message": "User not found.",
            "status": "error",
            "log": "FAILED: Login - user not found - " + username
        })

    try:
        decrypted = decrypt_data(row[0])
        if decrypted == password:
            return jsonify({
                "message": "Login successful! Welcome " + username,
                "status": "success",
                "log": "SUCCESS: Login - " + username
            })
        else:
            return jsonify({
                "message": "Wrong password.",
                "status": "error",
                "log": "FAILED: Wrong password - " + username
            })
    except Exception:
        return jsonify({
            "message": "Error verifying password.",
            "status": "error",
            "log": "ERROR: Decryption failed"
        })

if __name__ == "__main__":
    init_db()
    print("============================")
    print("  Task 2 - Secure Login")
    print("  Open: http://127.0.0.1:5001")
    print("============================")
    app.run(host="127.0.0.1", port=5001)
