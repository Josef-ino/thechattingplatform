export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }));
    }

    try {
      if (url.pathname === "/api/register" && request.method === "POST") {
        return withCors(await handleRegister(request, env));
      }
      if (url.pathname === "/api/verify" && request.method === "POST") {
        return withCors(await handleVerify(request, env));
      }
      if (url.pathname === "/api/login" && request.method === "POST") {
        return withCors(await handleLogin(request, env));
      }
      if (url.pathname === "/api/sync" && request.method === "POST") {
        return withCors(await handleSync(request, env));
      }
      if (url.pathname === "/api/rooms" && request.method === "POST") {
        return withCors(await handleCreateRoom(request, env));
      }
      if (url.pathname === "/api/messages" && request.method === "POST") {
        return withCors(await handleSendMessage(request, env));
      }

      if (url.pathname === "/" && request.method === "GET") {
        return new Response(renderHtml(), {
          headers: {
            "content-type": "text/html; charset=utf-8",
          },
        });
      }

      return withCors(
        json(
          {
            error: "Not Found",
          },
          404
        )
      );
    } catch (error) {
      return withCors(
        json(
          {
            error: "Internal Server Error",
            detail: error instanceof Error ? error.message : "unknown",
          },
          500
        )
      );
    }
  },
};

function withCors(response) {
  response.headers.set("Access-Control-Allow-Origin", "*");
  response.headers.set("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  response.headers.set("Access-Control-Allow-Headers", "Content-Type,Authorization");
  return response;
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
    },
  });
}

async function readJson(request) {
  const contentType = request.headers.get("content-type") || "";
  if (!contentType.includes("application/json")) {
    throw new Error("Expected application/json body");
  }
  return request.json();
}

async function handleRegister(request, env) {
  const body = await readJson(request);
  const username = normalizeUsername(body.username);
  const email = normalizeEmail(body.email);
  const password = typeof body.password === "string" ? body.password : "";

  if (!username || !email || password.length < 6) {
    return json(
      { error: "Neplatná data. Vyžadováno: username, email, password (min. 6)." },
      400
    );
  }

  const salt = randomHex(16);
  const passwordHash = await hashPassword(password, salt);
  const verifyCode = generateVerifyCode();
  const now = Date.now();

  try {
    await env.DB.prepare(
      "INSERT INTO users (username, email, password_hash, verify_code, verified, last_seen) VALUES (?, ?, ?, ?, 0, ?)"
    )
      .bind(username, email, `${salt}:${passwordHash}`, verifyCode, now)
      .run();
  } catch (error) {
    return json({ error: "Uživatel nebo email už existuje." }, 409);
  }

  const emailResult = await sendVerifyCodeEmail(env, {
    username,
    email,
    code: verifyCode,
  });

  if (!emailResult.ok) {
    await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(username).run();
    return json({ error: emailResult.error }, 502);
  }

  return json({ ok: true, message: "Uživatel vytvořen. Ověřovací kód byl odeslán e-mailem." });
}

async function handleVerify(request, env) {
  const body = await readJson(request);
  const username = normalizeUsername(body.username);
  const code = typeof body.code === "string" ? body.code.trim() : "";

  if (!username || !/^\d{6}$/.test(code)) {
    return json({ error: "Neplatný username nebo kód." }, 400);
  }

  const user = await env.DB.prepare("SELECT verify_code, verified FROM users WHERE username = ?")
    .bind(username)
    .first();
  if (!user) {
    return json({ error: "Uživatel neexistuje." }, 404);
  }
  if (Number(user.verified) === 1) {
    return json({ ok: true, message: "Uživatel je již ověřen." });
  }
  if (user.verify_code !== code) {
    return json({ error: "Nesprávný ověřovací kód." }, 401);
  }

  await env.DB.prepare("UPDATE users SET verified = 1, verify_code = NULL WHERE username = ?")
    .bind(username)
    .run();
  return json({ ok: true, message: "Účet byl úspěšně ověřen." });
}

async function handleLogin(request, env) {
  const body = await readJson(request);
  const username = normalizeUsername(body.username);
  const password = typeof body.password === "string" ? body.password : "";

  if (!username || !password) {
    return json({ error: "Chybí username nebo password." }, 400);
  }

  const user = await env.DB.prepare(
    "SELECT username, password_hash, verified FROM users WHERE username = ?"
  )
    .bind(username)
    .first();

  if (!user) {
    return json({ error: "Nesprávné přihlašovací údaje." }, 401);
  }
  if (Number(user.verified) !== 1) {
    return json({ error: "Účet není ověřen." }, 403);
  }

  const [salt, storedHash] = String(user.password_hash || "").split(":");
  if (!salt || !storedHash) {
    return json({ error: "Poškozené heslo účtu." }, 500);
  }

  const candidateHash = await hashPassword(password, salt);
  if (candidateHash !== storedHash) {
    return json({ error: "Nesprávné přihlašovací údaje." }, 401);
  }

  const token = await createToken(username, env.AUTH_SECRET || "dev-secret-change-me");
  await env.DB.prepare("UPDATE users SET last_seen = ? WHERE username = ?")
    .bind(Date.now(), username)
    .run();

  return json({ username, token });
}

async function handleSync(request, env) {
  const body = await readJson(request);
  const username = normalizeUsername(body.username);
  const roomId = Number(body.roomId);

  if (!username || !Number.isInteger(roomId)) {
    return json({ error: "Chybí username nebo roomId." }, 400);
  }

  const now = Date.now();
  await env.DB.prepare("UPDATE users SET last_seen = ? WHERE username = ?")
    .bind(now, username)
    .run();

  const [roomsResult, onlineResult, messagesResult] = await Promise.all([
    env.DB.prepare("SELECT id, name, created_by FROM rooms ORDER BY name ASC").all(),
    env.DB.prepare(
      "SELECT username, last_seen FROM users WHERE verified = 1 AND last_seen > ? ORDER BY username ASC"
    )
      .bind(now - 10000)
      .all(),
    env.DB.prepare(
      "SELECT id, room_id, username, content, created_at FROM messages WHERE room_id = ? ORDER BY id DESC LIMIT 50"
    )
      .bind(roomId)
      .all(),
  ]);

  const messages = (messagesResult.results || []).reverse();
  return json({
    rooms: roomsResult.results || [],
    onlineUsers: onlineResult.results || [],
    messages,
    serverTime: now,
  });
}

async function handleCreateRoom(request, env) {
  const body = await readJson(request);
  const name = typeof body.name === "string" ? body.name.trim() : "";
  const username = normalizeUsername(body.username);
  const token = typeof body.token === "string" ? body.token : "";

  if (!/^[\p{L}\p{N}_\- ]{1,40}$/u.test(name)) {
    return json({ error: "Název skupiny musí mít 1-40 znaků." }, 400);
  }
  if (!(await verifyToken(token, username, env.AUTH_SECRET || "dev-secret-change-me"))) {
    return json({ error: "Neplatný token." }, 401);
  }

  try {
    const result = await env.DB.prepare("INSERT INTO rooms (name, created_by) VALUES (?, ?)")
      .bind(name, username)
      .run();
    return json({ ok: true, roomId: result.meta.last_row_id });
  } catch {
    return json({ error: "Skupina s tímto názvem již existuje." }, 409);
  }
}

async function handleSendMessage(request, env) {
  const body = await readJson(request);
  const roomId = Number(body.roomId);
  const username = normalizeUsername(body.username);
  const token = typeof body.token === "string" ? body.token : "";
  const content = typeof body.content === "string" ? body.content.trim() : "";

  if (!Number.isInteger(roomId) || !username || !content) {
    return json({ error: "Chybí roomId, username nebo obsah zprávy." }, 400);
  }
  if (content.length > 2000) {
    return json({ error: "Zpráva je příliš dlouhá (max 2000 znaků)." }, 400);
  }
  if (!(await verifyToken(token, username, env.AUTH_SECRET || "dev-secret-change-me"))) {
    return json({ error: "Neplatný token." }, 401);
  }

  const room = await env.DB.prepare("SELECT id FROM rooms WHERE id = ?").bind(roomId).first();
  if (!room) {
    return json({ error: "Skupina neexistuje." }, 404);
  }

  await env.DB.prepare(
    "INSERT INTO messages (room_id, username, content, created_at) VALUES (?, ?, ?, datetime('now'))"
  )
    .bind(roomId, username, content)
    .run();

  return json({ ok: true });
}

async function sendVerifyCodeEmail(env, { username, email, code }) {
  const serviceId = env.EMAILJS_SERVICE_ID;
  const templateId = env.EMAILJS_TEMPLATE_ID;
  const userId = env.EMAILJS_USER_ID;

  if (!serviceId || !templateId || !userId) {
    return { ok: false, error: "Chybí EmailJS konfigurace v env proměnných." };
  }

  const response = await fetch("https://api.emailjs.com/api/v1.0/email/send", {
    method: "POST",
    headers: {
      "content-type": "application/json",
    },
    body: JSON.stringify({
      service_id: serviceId,
      template_id: templateId,
      user_id: userId,
      template_params: {
        to_name: username,
        to_email: email,
        code,
      },
    }),
  });

  if (!response.ok) {
    const detail = await response.text();
    return { ok: false, error: `EmailJS chyba: ${response.status} ${detail}` };
  }
  return { ok: true };
}

async function createToken(username, secret) {
  const issuedAt = Date.now();
  const payload = `${username}.${issuedAt}`;
  const signature = await hmacHex(payload, secret);
  return `${payload}.${signature}`;
}

async function verifyToken(token, username, secret) {
  const parts = token.split(".");
  if (parts.length !== 3) {
    return false;
  }
  const [tokenUsername, issuedAtRaw, signature] = parts;
  if (tokenUsername !== username) {
    return false;
  }
  const issuedAt = Number(issuedAtRaw);
  if (!Number.isFinite(issuedAt)) {
    return false;
  }

  const maxAgeMs = 1000 * 60 * 60 * 24 * 7;
  if (Date.now() - issuedAt > maxAgeMs) {
    return false;
  }

  const payload = `${tokenUsername}.${issuedAtRaw}`;
  const expected = await hmacHex(payload, secret);
  return expected === signature;
}

async function hmacHex(value, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(value));
  return bytesToHex(new Uint8Array(sig));
}

async function hashPassword(password, salt) {
  const input = new TextEncoder().encode(`${salt}:${password}`);
  const digest = await crypto.subtle.digest("SHA-256", input);
  return bytesToHex(new Uint8Array(digest));
}

function normalizeUsername(value) {
  if (typeof value !== "string") {
    return "";
  }
  const trimmed = value.trim();
  if (!/^[a-zA-Z0-9_]{3,24}$/.test(trimmed)) {
    return "";
  }
  return trimmed;
}

function normalizeEmail(value) {
  if (typeof value !== "string") {
    return "";
  }
  const trimmed = value.trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
    return "";
  }
  return trimmed;
}

function generateVerifyCode() {
  const n = Math.floor(Math.random() * 1000000);
  return String(n).padStart(6, "0");
}

function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function renderHtml() {
  return `<!DOCTYPE html>
<html lang="cs">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Cloudflare Chat</title>
  <style>
    :root {
      --bg: #1e1f22;
      --panel: #2b2d31;
      --panel-2: #313338;
      --text: #f2f3f5;
      --muted: #b5bac1;
      --accent: #5865f2;
      --success: #3ba55c;
      --danger: #ed4245;
      --border: #202225;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: Inter, Segoe UI, sans-serif;
      background: var(--bg);
      color: var(--text);
      height: 100vh;
      overflow: hidden;
    }
    .hidden { display: none !important; }
    .auth-wrap {
      height: 100vh;
      display: grid;
      place-items: center;
      padding: 16px;
    }
    .auth-card {
      width: 100%;
      max-width: 420px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 20px;
    }
    .tabs {
      display: flex;
      gap: 8px;
      margin-bottom: 16px;
    }
    .tab-btn {
      flex: 1;
      border: 0;
      background: var(--panel-2);
      color: var(--text);
      padding: 10px;
      border-radius: 8px;
      cursor: pointer;
    }
    .tab-btn.active { background: var(--accent); }
    .form {
      display: grid;
      gap: 10px;
    }
    input, button {
      border-radius: 8px;
      border: 1px solid #3f4248;
      background: #1b1c20;
      color: var(--text);
      padding: 10px;
      font-size: 14px;
    }
    button {
      background: var(--accent);
      border: 0;
      cursor: pointer;
      font-weight: 600;
    }
    .status {
      font-size: 13px;
      color: var(--muted);
      min-height: 18px;
    }
    .status.error { color: var(--danger); }
    .status.success { color: var(--success); }
    .layout {
      display: grid;
      grid-template-columns: 280px 1fr;
      height: 100vh;
    }
    .sidebar {
      background: var(--panel);
      border-right: 1px solid var(--border);
      display: grid;
      grid-template-rows: auto auto 1fr auto;
      min-height: 0;
    }
    .section {
      padding: 12px;
      border-bottom: 1px solid var(--border);
    }
    .section h3 {
      margin: 0 0 10px;
      font-size: 12px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.06em;
    }
    .room-list, .online-list {
      display: grid;
      gap: 6px;
      max-height: 40vh;
      overflow: auto;
    }
    .room-item {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 8px;
      border-radius: 6px;
      background: transparent;
      cursor: pointer;
      color: var(--text);
      border: 0;
      width: 100%;
      text-align: left;
    }
    .room-item.active, .room-item:hover { background: var(--panel-2); }
    .dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: var(--success);
      display: inline-block;
    }
    .user-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .main {
      display: grid;
      grid-template-rows: auto 1fr auto;
      min-height: 0;
    }
    .main-header {
      border-bottom: 1px solid var(--border);
      padding: 14px 16px;
      font-weight: 600;
      background: #1f2024;
    }
    .messages {
      overflow: auto;
      padding: 16px;
      display: grid;
      gap: 10px;
      align-content: start;
    }
    .msg {
      background: #23252a;
      border: 1px solid #2f3238;
      border-radius: 10px;
      padding: 10px;
    }
    .msg-meta {
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 4px;
    }
    .composer {
      border-top: 1px solid var(--border);
      padding: 12px;
      background: #1f2024;
      display: flex;
      gap: 8px;
    }
    .composer input {
      flex: 1;
      background: #2b2d31;
    }
  </style>
</head>
<body>
  <div id="authView" class="auth-wrap">
    <div class="auth-card">
      <div class="tabs">
        <button class="tab-btn active" data-tab="login">Přihlášení</button>
        <button class="tab-btn" data-tab="register">Registrace</button>
        <button class="tab-btn" data-tab="verify">Ověření</button>
      </div>

      <form id="loginForm" class="form">
        <input id="loginUsername" placeholder="Username" autocomplete="username" />
        <input id="loginPassword" type="password" placeholder="Heslo" autocomplete="current-password" />
        <button type="submit">Přihlásit</button>
      </form>

      <form id="registerForm" class="form hidden">
        <input id="registerUsername" placeholder="Username (3-24, a-zA-Z0-9_)" />
        <input id="registerEmail" type="email" placeholder="E-mail" />
        <input id="registerPassword" type="password" placeholder="Heslo (min. 6)" />
        <button type="submit">Registrovat</button>
      </form>

      <form id="verifyForm" class="form hidden">
        <input id="verifyUsername" placeholder="Username" />
        <input id="verifyCode" placeholder="6místný kód" />
        <button type="submit">Ověřit účet</button>
      </form>

      <p id="authStatus" class="status"></p>
    </div>
  </div>

  <div id="chatView" class="layout hidden">
    <aside class="sidebar">
      <div class="section">
        <h3>Skupiny</h3>
        <div id="roomList" class="room-list"></div>
        <button id="addRoomBtn" style="margin-top: 10px;">+ Nová skupina</button>
      </div>
      <div class="section" style="min-height: 0;">
        <h3>Online uživatelé</h3>
        <div id="onlineList" class="online-list"></div>
      </div>
      <div class="section user-row">
        <span id="currentUserLabel"></span>
        <button id="logoutBtn" style="background: var(--danger);">Odhlásit</button>
      </div>
    </aside>

    <main class="main">
      <div id="roomTitle" class="main-header"># obecny</div>
      <div id="messages" class="messages"></div>
      <form id="sendForm" class="composer">
        <input id="messageInput" maxlength="2000" placeholder="Napište zprávu..." />
        <button type="submit">Odeslat</button>
      </form>
    </main>
  </div>

  <script>
    const authView = document.getElementById("authView");
    const chatView = document.getElementById("chatView");
    const authStatus = document.getElementById("authStatus");
    const roomList = document.getElementById("roomList");
    const onlineList = document.getElementById("onlineList");
    const roomTitle = document.getElementById("roomTitle");
    const messagesEl = document.getElementById("messages");
    const currentUserLabel = document.getElementById("currentUserLabel");

    let state = {
      username: localStorage.getItem("chat_username") || "",
      token: localStorage.getItem("chat_token") || "",
      rooms: [],
      activeRoomId: null,
      pollTimer: null
    };

    function setStatus(message, kind) {
      authStatus.textContent = message || "";
      authStatus.className = "status" + (kind ? " " + kind : "");
    }

    function switchTab(tab) {
      document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.tab === tab);
      });
      document.getElementById("loginForm").classList.toggle("hidden", tab !== "login");
      document.getElementById("registerForm").classList.toggle("hidden", tab !== "register");
      document.getElementById("verifyForm").classList.toggle("hidden", tab !== "verify");
      setStatus("");
    }

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    function escapeHtml(str) {
      return String(str)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
    }

    async function api(path, payload) {
      const res = await fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || "API chyba");
      }
      return data;
    }

    document.getElementById("registerForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const username = document.getElementById("registerUsername").value.trim();
        const email = document.getElementById("registerEmail").value.trim();
        const password = document.getElementById("registerPassword").value;
        const data = await api("/api/register", { username, email, password });
        setStatus(data.message || "Registrace proběhla.", "success");
        document.getElementById("verifyUsername").value = username;
        switchTab("verify");
      } catch (err) {
        setStatus(err.message, "error");
      }
    });

    document.getElementById("verifyForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const username = document.getElementById("verifyUsername").value.trim();
        const code = document.getElementById("verifyCode").value.trim();
        const data = await api("/api/verify", { username, code });
        setStatus(data.message || "Účet ověřen.", "success");
        switchTab("login");
        document.getElementById("loginUsername").value = username;
      } catch (err) {
        setStatus(err.message, "error");
      }
    });

    document.getElementById("loginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const username = document.getElementById("loginUsername").value.trim();
        const password = document.getElementById("loginPassword").value;
        const data = await api("/api/login", { username, password });
        state.username = data.username;
        state.token = data.token;
        localStorage.setItem("chat_username", state.username);
        localStorage.setItem("chat_token", state.token);
        enterChat();
      } catch (err) {
        setStatus(err.message, "error");
      }
    });

    document.getElementById("logoutBtn").addEventListener("click", () => {
      if (state.pollTimer) {
        clearInterval(state.pollTimer);
      }
      localStorage.removeItem("chat_username");
      localStorage.removeItem("chat_token");
      state = { username: "", token: "", rooms: [], activeRoomId: null, pollTimer: null };
      chatView.classList.add("hidden");
      authView.classList.remove("hidden");
      switchTab("login");
    });

    document.getElementById("addRoomBtn").addEventListener("click", async () => {
      const name = prompt("Název nové skupiny:");
      if (!name) {
        return;
      }
      try {
        await api("/api/rooms", {
          name,
          username: state.username,
          token: state.token
        });
        await syncNow();
      } catch (err) {
        alert(err.message);
      }
    });

    document.getElementById("sendForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const input = document.getElementById("messageInput");
      const content = input.value.trim();
      if (!content || !state.activeRoomId) {
        return;
      }
      try {
        await api("/api/messages", {
          roomId: state.activeRoomId,
          username: state.username,
          token: state.token,
          content
        });
        input.value = "";
        await syncNow();
      } catch (err) {
        alert(err.message);
      }
    });

    async function syncNow() {
      if (!state.username || !state.activeRoomId) {
        return;
      }
      try {
        const data = await api("/api/sync", {
          username: state.username,
          roomId: state.activeRoomId
        });
        state.rooms = data.rooms || [];

        if (!state.activeRoomId && state.rooms.length > 0) {
          state.activeRoomId = state.rooms[0].id;
        }
        if (!state.rooms.find((r) => r.id === state.activeRoomId) && state.rooms.length > 0) {
          state.activeRoomId = state.rooms[0].id;
        }

        renderRooms();
        renderOnline(data.onlineUsers || []);
        renderMessages(data.messages || []);
      } catch (err) {
        if (String(err.message || "").toLowerCase().includes("token")) {
          localStorage.removeItem("chat_username");
          localStorage.removeItem("chat_token");
          location.reload();
        }
      }
    }

    function renderRooms() {
      roomList.innerHTML = "";
      state.rooms.forEach((room) => {
        const btn = document.createElement("button");
        btn.className = "room-item" + (room.id === state.activeRoomId ? " active" : "");
        btn.textContent = "# " + room.name;
        btn.addEventListener("click", async () => {
          state.activeRoomId = room.id;
          renderRooms();
          await syncNow();
        });
        roomList.appendChild(btn);
      });

      const active = state.rooms.find((r) => r.id === state.activeRoomId);
      roomTitle.textContent = active ? "# " + active.name : "#";
    }

    function renderOnline(users) {
      onlineList.innerHTML = "";
      users.forEach((u) => {
        const row = document.createElement("div");
        row.innerHTML = '<span class="dot"></span> ' + escapeHtml(u.username);
        onlineList.appendChild(row);
      });
    }

    function renderMessages(messages) {
      const shouldStickToBottom =
        messagesEl.scrollTop + messagesEl.clientHeight >= messagesEl.scrollHeight - 80;

      messagesEl.innerHTML = "";
      messages.forEach((m) => {
        const created = new Date(m.created_at + "Z");
        const el = document.createElement("div");
        el.className = "msg";
        el.innerHTML =
          '<div class="msg-meta"><strong>' + escapeHtml(m.username) + '</strong> • ' +
          escapeHtml(created.toLocaleString("cs-CZ")) + "</div>" +
          '<div class="msg-content">' + escapeHtml(m.content) + "</div>";
        messagesEl.appendChild(el);
      });

      if (shouldStickToBottom) {
        messagesEl.scrollTop = messagesEl.scrollHeight;
      }
    }

    function enterChat() {
      authView.classList.add("hidden");
      chatView.classList.remove("hidden");
      currentUserLabel.textContent = state.username;
      if (state.pollTimer) {
        clearInterval(state.pollTimer);
      }

      state.activeRoomId = state.activeRoomId || 1;
      syncNow();
      state.pollTimer = setInterval(syncNow, 2500);
    }

    if (state.username && state.token) {
      enterChat();
    }
  </script>
</body>
</html>`;
}
