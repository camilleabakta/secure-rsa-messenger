from flask import Flask, render_template_string, request
from flask_socketio import SocketIO, emit
import os, random, secrets, datetime, json, math

app = Flask(__name__)
app.config['SECRET_KEY'] = os.urandom(24)
socketio = SocketIO(app, cors_allowed_origins="*")

# ----- FICHIERS DE STOCKAGE -----
USERS_DB = "users.json"
MSGS_DB = "messages.json"

def load_db(file):
    if os.path.exists(file):
        with open(file, 'r') as f: return json.load(f)
    return {}

def save_db(file, data):
    with open(file, 'w') as f: json.dump(data, f)

# ----- MOTEUR RSA -----
class RSA:
    def generate_keys(self, bits=1024):
        p, q = self.gen_prime(bits//2), self.gen_prime(bits//2)
        n, e = p * q, 65537
        phi = (p - 1) * (q - 1)
        d = pow(e, -1, phi)
        return {"n": n, "e": e, "d": d}

    def gen_prime(self, bits):
        while True:
            p = secrets.randbits(bits) | (1 << (bits - 1)) | 1
            if self.is_prime(p): return p

    def is_prime(self, n):
        if n < 2: return False
        for _ in range(5):
            a = secrets.randbelow(n - 3) + 2
            if pow(a, n - 1, n) != 1: return False
        return True

    def encrypt(self, message, n, e):
        m = int.from_bytes(message.encode(), "big")
        return format(pow(m, e, n), "x")

    def decrypt(self, hex_c, d, n):
        c = int(hex_c, 16)
        m = pow(c, d, n)
        return m.to_bytes((m.bit_length() + 7) // 8, "big").decode(errors="replace")

rsa = RSA()

# ----- INTERFACE HTML -----
HTML_TEMPLATE = '''
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <title>TERMINAL RSA SECURISE</title>
    <script src="https://cdn.socket.io/4.5.4/socket.io.min.js"></script>
    <style>
        body { font-family: 'Courier New', monospace; margin: 0; display: flex; height: 100vh; background: #050505; color: #00ff41; }
        
        /* Overlay Login */
        #login-overlay { position: fixed; inset: 0; background: #000; z-index: 2000; display: flex; align-items: center; justify-content: center; flex-direction: column; }
        .login-box { border: 1px solid #00ff41; padding: 40px; text-align: center; background: #0a0a0a; }
        
        /* Sidebar */
        .sidebar { width: 320px; background: #0a0a0a; border-right: 1px solid #1a1a1a; display: flex; flex-direction: column; }
        .sidebar-header { padding: 20px; border-bottom: 1px solid #1a1a1a; }
        .key-box { background: #000; border: 1px dashed #00ff41; padding: 10px; font-size: 11px; margin-top: 10px; word-break: break-all; color: #fff; }
        
        .contact-list { flex: 1; overflow-y: auto; }
        .contact { padding: 15px; border-bottom: 1px solid #111; cursor: pointer; color: #008822; }
        .contact:hover { background: #111; color: #00ff41; }
        .contact.active { background: #002200; color: #00ff41; border-left: 4px solid #00ff41; }

        /* Main View */
        .main { flex: 1; display: flex; flex-direction: column; }
        .chat-header { padding: 15px; background: #0a0a0a; border-bottom: 1px solid #1a1a1a; font-size: 1.2em; }
        .messages { flex: 1; overflow-y: auto; padding: 20px; background: #050505; display: flex; flex-direction: column; gap: 20px; }
        
        .msg-unit { border: 1px solid #1a1a1a; padding: 15px; max-width: 85%; }
        .msg-unit.sent { align-self: flex-end; border-color: #004400; }
        .msg-unit.received { align-self: flex-start; border-color: #002244; }
        
        .cipher { font-size: 12px; color: #555; background: #000; padding: 8px; margin: 8px 0; word-break: break-all; border: 1px solid #111; }
        .decrypted-text { color: #fff; font-weight: bold; padding: 10px; border-left: 3px solid #00ff41; background: #001100; display: none; margin-top: 10px; }
        
        .btn-dec { background: transparent; border: 1px solid #00ff41; color: #00ff41; padding: 5px 10px; cursor: pointer; font-family: monospace; }
        .btn-dec:hover { background: #00ff41; color: #000; }

        .input-area { padding: 20px; background: #0a0a0a; border-top: 1px solid #1a1a1a; display: flex; gap: 10px; }
        input { background: #000; border: 1px solid #1a1a1a; color: #00ff41; padding: 12px; font-family: 'Courier New'; outline: none; }
        button#send-btn { background: #00ff41; color: #000; border: none; padding: 0 30px; cursor: pointer; font-weight: bold; }
    </style>
</head>
<body>

    <div id="login-overlay">
        <div class="login-box">
            <h2>ACCÈS SYSTÈME RSA</h2>
            <input type="text" id="pseudo-input" placeholder="ENTREZ VOTRE PSEUDO..." style="width: 250px;"><br><br>
            <button class="btn-dec" onclick="login()">INITIALISER SESSION</button>
        </div>
    </div>

    <div class="sidebar">
        <div class="sidebar-header">
            ID_SESSION: <b id="display-name">---</b><br><br>
            CLE_PRIVEE_D (HEX):
            <div class="key-box" id="display-key">---</div>
            <small style="color: #666;">(Nécessaire pour lire vos messages)</small>
        </div>
        <div class="contact-list" id="contacts"></div>
    </div>

    <div class="main">
        <div class="chat-header">> CONSOLE_LOG: <span id="target-name">AUCUNE_SELECTION</span></div>
        <div class="messages" id="messages"></div>
        <div class="input-area" id="ui-input" style="display:none">
            <input type="text" id="msg-input" placeholder="ENTRER MESSAGE..." style="flex:1">
            <button id="send-btn" onclick="sendMessage()">ENVOYER</button>
        </div>
    </div>

    <script>
        const socket = io();
        let myName = "", myD = "", myN = "", currentTarget = null;

        function login() {
            const p = document.getElementById('pseudo-input').value.trim();
            if(!p) return;
            myName = p;
            socket.emit('user_login', { name: p });
        }

        socket.on('login_success', d => {
            myD = d.d; myN = d.n;
            document.getElementById('login-overlay').style.display = 'none';
            document.getElementById('display-name').textContent = myName;
            document.getElementById('display-key').textContent = myD;
            socket.emit('get_users');
        });

        socket.on('user_list', users => {
            const list = document.getElementById('contacts');
            list.innerHTML = "";
            users.forEach(u => {
                if(u === myName) return;
                const div = document.createElement('div');
                div.className = "contact";
                div.textContent = "> " + u;
                div.onclick = () => selectContact(u);
                list.appendChild(div);
            });
        });

        function selectContact(name) {
            currentTarget = name;
            document.getElementById('target-name').textContent = name;
            document.getElementById('ui-input').style.display = 'flex';
            document.querySelectorAll('.contact').forEach(c => c.classList.remove('active'));
            socket.emit('get_history', { target: name });
        }

        socket.on('history', msgs => {
            const box = document.getElementById('messages');
            box.innerHTML = "";
            msgs.forEach(m => {
                const isMe = m.from === myName;
                const div = document.createElement('div');
                div.className = "msg-unit " + (isMe ? "sent" : "received");
                div.innerHTML = `
                    <div style="font-size:10px; color:#555;">[${m.time}] FROM: ${m.from}</div>
                    <div class="cipher">${m.body}</div>
                    <div class="decrypted-text" id="plain-${m.id}"></div>
                    ${!isMe ? `<button class="btn-dec" id="btn-${m.id}" onclick="decrypt('${m.id}', '${m.body}')">DECHIFFRER</button>` : ''}
                `;
                box.appendChild(div);
            });
            box.scrollTop = box.scrollHeight;
        });

        function sendMessage() {
            const inp = document.getElementById('msg-input');
            if(!inp.value || !currentTarget) return;
            socket.emit('send_msg', { to: currentTarget, text: inp.value });
            inp.value = "";
        }

        function decrypt(id, cipher) {
            const keyD = prompt("ENTREZ VOTRE CLÉ PRIVÉE (d) :");
            if(!keyD) return;
            socket.emit('request_decrypt', { id: id, cipher: cipher, d: keyD });
        }

        socket.on('decrypt_res', d => {
            if(d.success) {
                const el = document.getElementById('plain-' + d.id);
                el.textContent = "> " + d.text;
                el.style.display = 'block';
                document.getElementById('btn-' + d.id).style.display = 'none';
            } else {
                alert("ERREUR : CLÉ PRIVÉE INCORRECTE");
            }
        });

        socket.on('refresh', () => { if(currentTarget) selectContact(currentTarget); });
    </script>
</body>
</html>
'''

@app.route('/')
def index(): return render_template_string(HTML_TEMPLATE)

@socketio.on('user_login')
def on_login(data):
    name = data['name']
    db_users = load_db(USERS_DB)
    
    if name not in db_users:
        keys = rsa.generate_keys()
        db_users[name] = {
            'n': keys['n'], 
            'e': keys['e'], 
            'd': format(keys['d'], 'x')
        }
        save_db(USERS_DB, db_users)
    
    user_data = db_users[name]
    emit('login_success', {'d': user_data['d'], 'n': user_data['n']})

@socketio.on('get_users')
def on_get_users():
    db_users = load_db(USERS_DB)
    emit('user_list', list(db_users.keys()), broadcast=True)

@socketio.on('get_history')
def on_history(data):
    my_name = ""
    for sid, n in request.sid, data['target']: pass 
    
    msgs = load_db(MSGS_DB)
    
    res = []
    
    emit('history', [m for m in msgs.values() if (m['from'] == data['target'] or m['to'] == data['target'])])

@socketio.on('send_msg')
def on_send(data):
    db_users = load_db(USERS_DB)
    pass

@socketio.on('send_msg')
def handle_send(data):
    db_users = load_db(USERS_DB)
    db_msgs = load_db(MSGS_DB)
    
    sender = None
    for name, info in db_users.items():
        pass
    
    target = data['to']
    text = data['text']
    
    n_dest = db_users[target]['n']
    e_dest = db_users[target]['e']
    
    cipher = rsa.encrypt(text, n_dest, e_dest)
    
    msg_id = secrets.token_hex(4)
   
    
@socketio.on('send_msg')
def handle_fixed_send(data):
    pass


@socketio.on('send_msg')
def final_send(data):
    pass

sid_to_name = {}

@socketio.on('user_login')
def final_login(data):
    name = data['name']
    sid_to_name[request.sid] = name
    db_users = load_db(USERS_DB)
    if name not in db_users:
        k = rsa.generate_keys()
        db_users[name] = {'n': k['n'], 'e': k['e'], 'd': format(k['d'], 'x')}
        save_db(USERS_DB, db_users)
    emit('login_success', db_users[name])
    emit('user_list', list(db_users.keys()), broadcast=True)

@socketio.on('get_history')
def final_history(data):
    my_name = sid_to_name.get(request.sid)
    target = data['target']
    db_msgs = load_db(MSGS_DB)
    res = [m for m in db_msgs.values() if (m['from']==my_name and m['to']==target) or (m['from']==target and m['to']==my_name)]
    emit('history', res)

@socketio.on('send_msg')
def final_msg(data):
    my_name = sid_to_name.get(request.sid)
    target = data['to']
    db_users = load_db(USERS_DB)
    db_msgs = load_db(MSGS_DB)
    
    cipher = rsa.encrypt(data['text'], db_users[target]['n'], db_users[target]['e'])
    m_id = secrets.token_hex(4)
    db_msgs[m_id] = {
        'id': m_id, 'from': my_name, 'to': target, 
        'body': cipher, 'time': datetime.datetime.now().strftime('%H:%M')
    }
    save_db(MSGS_DB, db_msgs)
    emit('refresh', broadcast=True)

@socketio.on('request_decrypt')
def final_decrypt(data):
    my_name = sid_to_name.get(request.sid)
    db_users = load_db(USERS_DB)
    try:
        res = rsa.decrypt(data['cipher'], int(data['d'], 16), db_users[my_name]['n'])
        emit('decrypt_res', {'id': data['id'], 'text': res, 'success': True})
    except:
        emit('decrypt_res', {'id': data['id'], 'success': False})

if __name__ == '__main__':
    socketio.run(app, host='0.0.0.0', port=5000, debug=False, allow_unsafe_werkzeug=True)
