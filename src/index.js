let migrationsPromise = null;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }));
    }

    try {
      await ensureMigrations(env);

      if (url.pathname === "/" && request.method === "GET") {
        return new Response(renderHtml(), {
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      }
      if (url.pathname === "/manifest.webmanifest" && request.method === "GET") {
        return new Response(renderManifest(), {
          headers: { "content-type": "application/manifest+json; charset=utf-8" },
        });
      }
      if (url.pathname === "/sw.js" && request.method === "GET") {
        return new Response(renderServiceWorker(), {
          headers: {
            "content-type": "application/javascript; charset=utf-8",
            "cache-control": "no-cache",
          },
        });
      }
      if (url.pathname === "/icon.svg" && request.method === "GET") {
        return new Response(renderAppIconSvg(), {
          headers: { "content-type": "image/svg+xml; charset=utf-8" },
        });
      }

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
      if (url.pathname === "/api/friends/request" && request.method === "POST") {
        return withCors(await handleFriendRequest(request, env));
      }
      if (url.pathname === "/api/friends/respond" && request.method === "POST") {
        return withCors(await handleFriendRespond(request, env));
      }
      if (url.pathname === "/api/direct/open" && request.method === "POST") {
        return withCors(await handleOpenDirect(request, env));
      }
      if (url.pathname === "/api/groups/create" && request.method === "POST") {
        return withCors(await handleCreateGroup(request, env));
      }
      if (url.pathname === "/api/groups/invite" && request.method === "POST") {
        return withCors(await handleInviteToGroup(request, env));
      }
      if (url.pathname === "/api/groups/role" && request.method === "POST") {
        return withCors(await handleUpdateGroupRole(request, env));
      }
      if (url.pathname === "/api/groups/delete" && request.method === "POST") {
        return withCors(await handleDeleteGroup(request, env));
      }
      if (url.pathname === "/api/messages" && request.method === "POST") {
        return withCors(await handleSendMessage(request, env));
      }
      if (url.pathname === "/api/profile" && request.method === "POST") {
        return withCors(await handleUpdateProfile(request, env));
      }
      if (url.pathname === "/api/account/delete/request" && request.method === "POST") {
        return withCors(await handleDeleteAccountRequest(request, env));
      }
      if (url.pathname === "/api/account/delete/confirm" && request.method === "POST") {
        return withCors(await handleDeleteAccountConfirm(request, env));
      }
      if (url.pathname === "/api/calls/signal" && request.method === "POST") {
        return withCors(await handleCallSignal(request, env));
      }

      return withCors(json({ error: "Not Found" }, 404));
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

function nowMs() {
  return Date.now();
}

async function ensureMigrations(env) {
  if (!migrationsPromise) {
    migrationsPromise = (async () => {
      try {
        await env.DB.prepare("ALTER TABLE messages ADD COLUMN client_msg_id TEXT").run();
      } catch (error) {
        const msg = String(error instanceof Error ? error.message : error || "");
        if (!msg.toLowerCase().includes("duplicate column name")) {
          throw error;
        }
      }
      await env.DB.prepare(
        "CREATE UNIQUE INDEX IF NOT EXISTS idx_messages_client_dedupe ON messages(chat_id, username, client_msg_id) WHERE client_msg_id IS NOT NULL"
      ).run();
    })();
  }
  await migrationsPromise;
}

function isUniqueConstraintError(error) {
  const msg = String(error instanceof Error ? error.message : error || "");
  return msg.toLowerCase().includes("unique constraint failed");
}

function tokenSecret(env) {
  return env.AUTH_SECRET || "dev-secret-change-me";
}

async function requireAuth(body, env) {
  const username = normalizeUsername(body.username);
  const token = typeof body.token === "string" ? body.token : "";
  if (!username || !token) {
    throw new Error("Chybí přihlášení.");
  }
  const valid = await verifyToken(token, username, tokenSecret(env));
  if (!valid) {
    throw new Error("Neplatný token.");
  }
  const user = await env.DB.prepare(
    "SELECT username, user_code, email, verified, avatar_url FROM users WHERE username = ?"
  )
    .bind(username)
    .first();
  if (!user || Number(user.verified) !== 1) {
    throw new Error("Uživatel není ověřen.");
  }
  return user;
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
  const createdAt = nowMs();

  let inserted = false;
  for (let i = 0; i < 10; i += 1) {
    const userCode = generateUserCode();
    try {
      await env.DB.prepare(
        "INSERT INTO users (user_code, username, email, password_hash, verify_code, delete_code, verified, last_seen, avatar_url) VALUES (?, ?, ?, ?, ?, NULL, 0, ?, NULL)"
      )
        .bind(userCode, username, email, `${salt}:${passwordHash}`, verifyCode, createdAt)
        .run();
      inserted = true;
      break;
    } catch {
      continue;
    }
  }

  if (!inserted) {
    return json({ error: "Uživatel nebo email už existuje." }, 409);
  }

  const emailResult = await sendCodeEmail(env, {
    username,
    email,
    code: verifyCode,
  });

  if (!emailResult.ok) {
    await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(username).run();
    return json({ error: emailResult.error }, 502);
  }

  return json({ ok: true, message: "Účet vytvořen. Ověřovací kód byl odeslán e-mailem." });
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
    return json({ ok: true, message: "Účet je již ověřen." });
  }
  if (String(user.verify_code || "") !== code) {
    return json({ error: "Nesprávný ověřovací kód." }, 401);
  }

  await env.DB.prepare("UPDATE users SET verified = 1, verify_code = NULL WHERE username = ?")
    .bind(username)
    .run();
  return json({ ok: true, message: "Účet byl ověřen." });
}

async function handleLogin(request, env) {
  const body = await readJson(request);
  const username = normalizeUsername(body.username);
  const password = typeof body.password === "string" ? body.password : "";

  if (!username || !password) {
    return json({ error: "Chybí username nebo heslo." }, 400);
  }

  const user = await env.DB.prepare(
    "SELECT username, user_code, password_hash, verified, avatar_url FROM users WHERE username = ?"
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

  await env.DB.prepare("UPDATE users SET last_seen = ? WHERE username = ?")
    .bind(nowMs(), username)
    .run();
  const token = await createToken(username, tokenSecret(env));

  return json({
    username: user.username,
    userCode: user.user_code,
    avatarUrl: user.avatar_url || "",
    token,
  });
}

async function handleSync(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const activeChatId = Number(body.activeChatId || 0);
  const sinceSignalId = Number(body.sinceSignalId || 0);
  const now = nowMs();

  await env.DB.prepare("UPDATE users SET last_seen = ? WHERE username = ?")
    .bind(now, user.username)
    .run();

  const [friendsRs, pendingRs, chatsRs] = await Promise.all([
    env.DB.prepare(
      `
      SELECT
        CASE WHEN f.user_a = ? THEN f.user_b ELSE f.user_a END AS friend_username,
        u.user_code AS friend_code,
        u.avatar_url AS friend_avatar,
        u.last_seen AS last_seen
      FROM friendships f
      JOIN users u ON u.username = CASE WHEN f.user_a = ? THEN f.user_b ELSE f.user_a END
      WHERE (f.user_a = ? OR f.user_b = ?) AND f.status = 'accepted'
      ORDER BY friend_username ASC
      `
    )
      .bind(user.username, user.username, user.username, user.username)
      .all(),
    env.DB.prepare(
      `
      SELECT
        f.requested_by,
        CASE WHEN f.user_a = ? THEN f.user_b ELSE f.user_a END AS other_user,
        u.user_code AS other_code
      FROM friendships f
      JOIN users u ON u.username = CASE WHEN f.user_a = ? THEN f.user_b ELSE f.user_a END
      WHERE (f.user_a = ? OR f.user_b = ?) AND f.status = 'pending'
      ORDER BY f.updated_at DESC
      `
    )
      .bind(user.username, user.username, user.username, user.username)
      .all(),
    env.DB.prepare(
      `
      SELECT
        c.id,
        c.type,
        c.name,
        c.created_by,
        c.created_at,
        cm.role AS my_role,
        (
          SELECT m.id
          FROM messages m
          WHERE m.chat_id = c.id
          ORDER BY m.id DESC
          LIMIT 1
        ) AS last_message_id,
        (
          SELECT m.username
          FROM messages m
          WHERE m.chat_id = c.id
          ORDER BY m.id DESC
          LIMIT 1
        ) AS last_message_user,
        (
          SELECT m.content
          FROM messages m
          WHERE m.chat_id = c.id
          ORDER BY m.id DESC
          LIMIT 1
        ) AS last_message_content,
        (
          SELECT m.created_at
          FROM messages m
          WHERE m.chat_id = c.id
          ORDER BY m.id DESC
          LIMIT 1
        ) AS last_message_at
      FROM chats c
      JOIN chat_members cm ON cm.chat_id = c.id
      WHERE cm.username = ?
      ORDER BY c.created_at DESC
      `
    )
      .bind(user.username)
      .all(),
  ]);

  const friends = (friendsRs.results || []).map((f) => ({
    username: f.friend_username,
    userCode: f.friend_code,
    avatarUrl: f.friend_avatar || "",
    online: Number(f.last_seen || 0) > now - 10000,
  }));

  const pendingIncoming = [];
  const pendingOutgoing = [];
  for (const p of pendingRs.results || []) {
    const item = { username: p.other_user, userCode: p.other_code };
    if (p.requested_by === user.username) {
      pendingOutgoing.push(item);
    } else {
      pendingIncoming.push(item);
    }
  }

  const chats = [];
  for (const raw of chatsRs.results || []) {
    if (raw.type === "direct") {
      const peer = await env.DB.prepare(
        `
        SELECT u.username, u.user_code, u.avatar_url, u.last_seen
        FROM chat_members cm
        JOIN users u ON u.username = cm.username
        WHERE cm.chat_id = ? AND cm.username <> ?
        LIMIT 1
        `
      )
        .bind(raw.id, user.username)
        .first();
      chats.push({
        id: raw.id,
        type: "direct",
        title: peer ? peer.username : "Soukromý chat",
        peer: peer
          ? {
              username: peer.username,
              userCode: peer.user_code,
              avatarUrl: peer.avatar_url || "",
              online: Number(peer.last_seen || 0) > now - 10000,
            }
          : null,
        isOwner: false,
        lastMessage: raw.last_message_id
          ? {
              id: Number(raw.last_message_id),
              username: raw.last_message_user,
              content: raw.last_message_content || "",
              createdAt: Number(raw.last_message_at || 0),
            }
          : null,
      });
    } else {
      chats.push({
        id: raw.id,
        type: "group",
        title: raw.name || "Skupina",
        createdBy: raw.created_by,
        isOwner: raw.created_by === user.username,
        myRole: raw.my_role || "member",
        lastMessage: raw.last_message_id
          ? {
              id: Number(raw.last_message_id),
              username: raw.last_message_user,
              content: raw.last_message_content || "",
              createdAt: Number(raw.last_message_at || 0),
            }
          : null,
      });
    }
  }

  let messages = [];
  let activeChat = null;
  if (Number.isInteger(activeChatId) && activeChatId > 0) {
    const member = await env.DB.prepare(
      "SELECT 1 FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
    )
      .bind(activeChatId, user.username)
      .first();
    if (member) {
      const [msgRs, chatRs, membersRs] = await Promise.all([
        env.DB.prepare(
        "SELECT id, chat_id, username, content, created_at, client_msg_id FROM messages WHERE chat_id = ? ORDER BY id DESC LIMIT 50"
        )
          .bind(activeChatId)
          .all(),
        env.DB.prepare("SELECT id, type, name, created_by FROM chats WHERE id = ?")
          .bind(activeChatId)
          .first(),
        env.DB.prepare(
          `
          SELECT u.username, u.user_code, u.avatar_url, u.last_seen, cm.role
          FROM chat_members cm
          JOIN users u ON u.username = cm.username
          WHERE cm.chat_id = ?
          ORDER BY u.username ASC
          `
        )
          .bind(activeChatId)
          .all(),
      ]);
      messages = (msgRs.results || []).reverse();
      activeChat = {
        id: chatRs.id,
        type: chatRs.type,
        title:
          chatRs.type === "group"
            ? chatRs.name || "Skupina"
            : (membersRs.results || []).find((m) => m.username !== user.username)?.username ||
              "Soukromý chat",
        isOwner: chatRs.created_by === user.username,
        myRole:
          (membersRs.results || []).find((m) => m.username === user.username)?.role || "member",
        members: (membersRs.results || []).map((m) => ({
          username: m.username,
          userCode: m.user_code,
          avatarUrl: m.avatar_url || "",
          online: Number(m.last_seen || 0) > now - 10000,
          role: m.role || "member",
        })),
      };
    }
  }

  const signalsRs = await env.DB.prepare(
    `
    SELECT id, chat_id, from_user, to_user, type, payload, created_at
    FROM call_signals
    WHERE id > ?
      AND from_user <> ?
      AND (to_user IS NULL OR to_user = ?)
      AND chat_id IN (SELECT chat_id FROM chat_members WHERE username = ?)
    ORDER BY id ASC
    LIMIT 200
    `
  )
    .bind(sinceSignalId, user.username, user.username, user.username)
    .all();

  const signals = (signalsRs.results || []).map((s) => ({
    id: s.id,
    chatId: s.chat_id,
    fromUser: s.from_user,
    toUser: s.to_user,
    type: s.type,
    payload: safeJsonParse(s.payload),
    createdAt: s.created_at,
  }));

  if (signals.length > 0) {
    const ids = signals.map((s) => s.id);
    const placeholders = ids.map(() => "?").join(",");
    await env.DB.prepare(`UPDATE call_signals SET consumed = 1 WHERE id IN (${placeholders})`)
      .bind(...ids)
      .run();
  }

  const lastSignalId = signals.length ? signals[signals.length - 1].id : sinceSignalId;
  return json({
    me: {
      username: user.username,
      userCode: user.user_code,
      avatarUrl: user.avatar_url || "",
    },
    friends,
    pendingIncoming,
    pendingOutgoing,
    chats,
    activeChat,
    messages,
    signals,
    lastSignalId,
    serverTime: now,
  });
}

async function handleFriendRequest(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const targetCode = normalizeUserCode(body.targetCode);
  if (!targetCode) {
    return json({ error: "Neplatný kód uživatele." }, 400);
  }

  const target = await env.DB.prepare(
    "SELECT username, user_code, verified FROM users WHERE user_code = ?"
  )
    .bind(targetCode)
    .first();
  if (!target || Number(target.verified) !== 1) {
    return json({ error: "Uživatel s tímto kódem neexistuje." }, 404);
  }
  if (target.username === user.username) {
    return json({ error: "Nemůžeš přidat sebe." }, 400);
  }

  const pair = sortedPair(user.username, target.username);
  const existing = await env.DB.prepare(
    "SELECT status, requested_by FROM friendships WHERE user_a = ? AND user_b = ?"
  )
    .bind(pair.a, pair.b)
    .first();

  if (existing && existing.status === "accepted") {
    return json({ error: "Už jste přátelé." }, 409);
  }
  if (existing && existing.status === "pending" && existing.requested_by === user.username) {
    return json({ error: "Žádost už byla odeslána." }, 409);
  }

  const ts = nowMs();
  if (!existing) {
    await env.DB.prepare(
      "INSERT INTO friendships (user_a, user_b, requested_by, status, created_at, updated_at) VALUES (?, ?, ?, 'pending', ?, ?)"
    )
      .bind(pair.a, pair.b, user.username, ts, ts)
      .run();
  } else {
    await env.DB.prepare(
      "UPDATE friendships SET requested_by = ?, status = 'pending', updated_at = ? WHERE user_a = ? AND user_b = ?"
    )
      .bind(user.username, ts, pair.a, pair.b)
      .run();
  }

  return json({ ok: true, message: "Žádost o přátelství odeslána." });
}

async function handleFriendRespond(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const requester = normalizeUsername(body.requesterUsername);
  const action = body.action === "accept" ? "accept" : body.action === "reject" ? "reject" : "";
  if (!requester || !action) {
    return json({ error: "Neplatná odpověď na žádost." }, 400);
  }

  const pair = sortedPair(user.username, requester);
  const existing = await env.DB.prepare(
    "SELECT status, requested_by FROM friendships WHERE user_a = ? AND user_b = ?"
  )
    .bind(pair.a, pair.b)
    .first();

  if (!existing || existing.status !== "pending" || existing.requested_by !== requester) {
    return json({ error: "Žádost už neexistuje." }, 404);
  }

  await env.DB.prepare("UPDATE friendships SET status = ?, updated_at = ? WHERE user_a = ? AND user_b = ?")
    .bind(action === "accept" ? "accepted" : "rejected", nowMs(), pair.a, pair.b)
    .run();

  return json({ ok: true });
}

async function handleOpenDirect(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const friendCode = normalizeUserCode(body.friendCode);
  if (!friendCode) {
    return json({ error: "Neplatný kód přítele." }, 400);
  }
  const friend = await env.DB.prepare("SELECT username, verified FROM users WHERE user_code = ?")
    .bind(friendCode)
    .first();
  if (!friend || Number(friend.verified) !== 1) {
    return json({ error: "Přítel neexistuje." }, 404);
  }
  if (friend.username === user.username) {
    return json({ error: "Nemůžeš otevřít chat sám se sebou." }, 400);
  }
  if (!(await areFriends(env, user.username, friend.username))) {
    return json({ error: "Nejste přátelé." }, 403);
  }

  const chatId = await getOrCreateDirectChat(env, user.username, friend.username);
  return json({ ok: true, chatId });
}

async function handleCreateGroup(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const name = typeof body.name === "string" ? body.name.trim() : "";
  const inviteCodes = Array.isArray(body.inviteCodes) ? body.inviteCodes : [];

  if (!/^[\p{L}\p{N}_\- ]{2,40}$/u.test(name)) {
    return json({ error: "Název skupiny musí mít 2-40 znaků." }, 400);
  }

  const ts = nowMs();
  const created = await env.DB.prepare(
    "INSERT INTO chats (type, name, created_by, direct_key, created_at) VALUES ('group', ?, ?, NULL, ?)"
  )
    .bind(name, user.username, ts)
    .run();
  const chatId = Number(created.meta.last_row_id);

  await env.DB.prepare(
    "INSERT INTO chat_members (chat_id, username, role, joined_at) VALUES (?, ?, 'owner', ?)"
  )
    .bind(chatId, user.username, ts)
    .run();

  for (const rawCode of inviteCodes) {
    const code = normalizeUserCode(rawCode);
    if (!code) continue;
    const target = await env.DB.prepare("SELECT username FROM users WHERE user_code = ?")
      .bind(code)
      .first();
    if (!target || target.username === user.username) continue;
    if (!(await areFriends(env, user.username, target.username))) continue;
    await env.DB.prepare(
      "INSERT OR IGNORE INTO chat_members (chat_id, username, role, joined_at) VALUES (?, ?, 'member', ?)"
    )
      .bind(chatId, target.username, ts)
      .run();
  }

  return json({ ok: true, chatId });
}

async function handleInviteToGroup(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const chatId = Number(body.chatId);
  const targetCode = normalizeUserCode(body.targetCode);
  if (!Number.isInteger(chatId) || chatId <= 0 || !targetCode) {
    return json({ error: "Neplatná data pozvánky." }, 400);
  }

  const chat = await env.DB.prepare("SELECT id, type FROM chats WHERE id = ?").bind(chatId).first();
  if (!chat || chat.type !== "group") {
    return json({ error: "Skupina neexistuje." }, 404);
  }

  const meMember = await env.DB.prepare(
    "SELECT role FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
  )
    .bind(chatId, user.username)
    .first();
  if (!meMember) {
    return json({ error: "Nejsi členem této skupiny." }, 403);
  }
  if (!["owner", "admin"].includes(String(meMember.role || ""))) {
    return json({ error: "Pozvánky mohou odesílat jen owner/admin." }, 403);
  }

  const target = await env.DB.prepare("SELECT username FROM users WHERE user_code = ?")
    .bind(targetCode)
    .first();
  if (!target) {
    return json({ error: "Uživatel neexistuje." }, 404);
  }
  if (!(await areFriends(env, user.username, target.username))) {
    return json({ error: "Do skupiny můžeš zvát jen přátele." }, 403);
  }

  await env.DB.prepare(
    "INSERT OR IGNORE INTO chat_members (chat_id, username, role, joined_at) VALUES (?, ?, 'member', ?)"
  )
    .bind(chatId, target.username, nowMs())
    .run();

  return json({ ok: true });
}

async function handleUpdateGroupRole(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const chatId = Number(body.chatId);
  const targetUsername = normalizeUsername(body.targetUsername);
  const role = body.role === "admin" ? "admin" : body.role === "member" ? "member" : "";
  if (!Number.isInteger(chatId) || chatId <= 0 || !targetUsername || !role) {
    return json({ error: "Neplatná data role." }, 400);
  }

  const chat = await env.DB.prepare("SELECT id, type, created_by FROM chats WHERE id = ?")
    .bind(chatId)
    .first();
  if (!chat || chat.type !== "group") {
    return json({ error: "Skupina neexistuje." }, 404);
  }
  if (chat.created_by !== user.username) {
    return json({ error: "Role může měnit jen owner." }, 403);
  }
  if (targetUsername === chat.created_by) {
    return json({ error: "Owner role nelze měnit." }, 400);
  }

  const targetMember = await env.DB.prepare(
    "SELECT 1 FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
  )
    .bind(chatId, targetUsername)
    .first();
  if (!targetMember) {
    return json({ error: "Uživatel není členem skupiny." }, 404);
  }

  await env.DB.prepare("UPDATE chat_members SET role = ? WHERE chat_id = ? AND username = ?")
    .bind(role, chatId, targetUsername)
    .run();

  return json({ ok: true });
}

async function handleDeleteGroup(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const chatId = Number(body.chatId);
  if (!Number.isInteger(chatId) || chatId <= 0) {
    return json({ error: "Neplatné chatId." }, 400);
  }

  const chat = await env.DB.prepare("SELECT id, type, created_by FROM chats WHERE id = ?")
    .bind(chatId)
    .first();
  if (!chat || chat.type !== "group") {
    return json({ error: "Skupina neexistuje." }, 404);
  }
  if (chat.created_by !== user.username) {
    return json({ error: "Skupinu může smazat jen autor." }, 403);
  }

  await env.DB.prepare("DELETE FROM chats WHERE id = ?").bind(chatId).run();
  return json({ ok: true });
}

async function handleSendMessage(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const chatId = Number(body.chatId);
  const content = typeof body.content === "string" ? body.content.trim() : "";
  const clientMessageIdRaw = typeof body.clientMessageId === "string" ? body.clientMessageId.trim() : "";
  const clientMessageId = clientMessageIdRaw ? clientMessageIdRaw.slice(0, 80) : null;
  if (!Number.isInteger(chatId) || chatId <= 0 || !content) {
    return json({ error: "Chybí chatId nebo obsah zprávy." }, 400);
  }
  if (content.length > 2000) {
    return json({ error: "Zpráva je příliš dlouhá (max 2000 znaků)." }, 400);
  }
  if (clientMessageId && !/^[a-zA-Z0-9._:-]{8,80}$/.test(clientMessageId)) {
    return json({ error: "Neplatné clientMessageId." }, 400);
  }

  const member = await env.DB.prepare(
    "SELECT 1 FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
  )
    .bind(chatId, user.username)
    .first();
  if (!member) {
    return json({ error: "Nemáš přístup do chatu." }, 403);
  }

  const createdAt = nowMs();
  try {
    const result = await env.DB.prepare(
      "INSERT INTO messages (chat_id, username, content, created_at, client_msg_id) VALUES (?, ?, ?, ?, ?)"
    )
      .bind(chatId, user.username, content, createdAt, clientMessageId)
      .run();
    return json({
      ok: true,
      duplicate: false,
      message: {
        id: Number(result.meta.last_row_id),
        chat_id: chatId,
        username: user.username,
        content,
        created_at: createdAt,
        client_msg_id: clientMessageId,
      },
    });
  } catch (error) {
    if (!(clientMessageId && isUniqueConstraintError(error))) {
      throw error;
    }
    const existing = await env.DB.prepare(
      `
      SELECT id, chat_id, username, content, created_at, client_msg_id
      FROM messages
      WHERE chat_id = ? AND username = ? AND client_msg_id = ?
      LIMIT 1
      `
    )
      .bind(chatId, user.username, clientMessageId)
      .first();
    if (!existing) {
      throw error;
    }
    return json({
      ok: true,
      duplicate: true,
      message: existing,
    });
  }
}

async function handleUpdateProfile(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const avatarUrlRaw = typeof body.avatarUrl === "string" ? body.avatarUrl.trim() : "";
  if (avatarUrlRaw.length > 1000) {
    return json({ error: "Avatar URL je příliš dlouhá." }, 400);
  }
  if (
    avatarUrlRaw &&
    !avatarUrlRaw.startsWith("http://") &&
    !avatarUrlRaw.startsWith("https://") &&
    !avatarUrlRaw.startsWith("data:image/")
  ) {
    return json({ error: "Avatar musí být http(s) URL nebo data:image." }, 400);
  }

  await env.DB.prepare("UPDATE users SET avatar_url = ? WHERE username = ?")
    .bind(avatarUrlRaw || null, user.username)
    .run();
  return json({ ok: true, avatarUrl: avatarUrlRaw });
}

async function handleDeleteAccountRequest(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const code = generateVerifyCode();
  await env.DB.prepare("UPDATE users SET delete_code = ? WHERE username = ?")
    .bind(code, user.username)
    .run();

  const emailResult = await sendCodeEmail(env, {
    username: user.username,
    email: user.email,
    code,
  });
  if (!emailResult.ok) {
    return json({ error: emailResult.error }, 502);
  }
  return json({ ok: true, message: "Potvrzovací kód pro smazání účtu byl odeslán e-mailem." });
}

async function handleDeleteAccountConfirm(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const code = typeof body.code === "string" ? body.code.trim() : "";
  if (!/^\d{6}$/.test(code)) {
    return json({ error: "Neplatný kód." }, 400);
  }

  const row = await env.DB.prepare("SELECT delete_code FROM users WHERE username = ?")
    .bind(user.username)
    .first();
  if (!row || String(row.delete_code || "") !== code) {
    return json({ error: "Nesprávný potvrzovací kód." }, 401);
  }

  await env.DB.prepare("DELETE FROM messages WHERE username = ?").bind(user.username).run();
  await env.DB.prepare("DELETE FROM users WHERE username = ?").bind(user.username).run();

  return json({ ok: true, message: "Účet byl smazán." });
}

async function handleCallSignal(request, env) {
  const body = await readJson(request);
  let user;
  try {
    user = await requireAuth(body, env);
  } catch (error) {
    return json({ error: error.message }, 401);
  }

  const chatId = Number(body.chatId);
  const type = typeof body.type === "string" ? body.type.trim() : "";
  const payload = body.payload && typeof body.payload === "object" ? body.payload : {};
  const toUsername = body.toUsername ? normalizeUsername(body.toUsername) : null;

  const allowedTypes = new Set([
    "call-invite",
    "call-join-request",
    "call-leave",
    "jitsi-start",
    "jitsi-join",
    "jitsi-leave",
    "webrtc-offer",
    "webrtc-answer",
    "webrtc-ice",
    "call-end",
  ]);
  if (!Number.isInteger(chatId) || chatId <= 0 || !allowedTypes.has(type)) {
    return json({ error: "Neplatný call signal." }, 400);
  }

  const member = await env.DB.prepare(
    "SELECT 1 FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
  )
    .bind(chatId, user.username)
    .first();
  if (!member) {
    return json({ error: "Nemáš přístup do chatu." }, 403);
  }

  if (toUsername) {
    const targetMember = await env.DB.prepare(
      "SELECT 1 FROM chat_members WHERE chat_id = ? AND username = ? LIMIT 1"
    )
      .bind(chatId, toUsername)
      .first();
    if (!targetMember) {
      return json({ error: "Cílový uživatel není členem chatu." }, 400);
    }
  }

  await env.DB.prepare(
    "INSERT INTO call_signals (chat_id, from_user, to_user, type, payload, consumed, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)"
  )
    .bind(chatId, user.username, toUsername, type, JSON.stringify(payload), nowMs())
    .run();

  return json({ ok: true });
}

async function areFriends(env, user1, user2) {
  const pair = sortedPair(user1, user2);
  const row = await env.DB.prepare(
    "SELECT 1 FROM friendships WHERE user_a = ? AND user_b = ? AND status = 'accepted' LIMIT 1"
  )
    .bind(pair.a, pair.b)
    .first();
  return !!row;
}

async function getOrCreateDirectChat(env, user1, user2) {
  const key = directKey(user1, user2);
  const existing = await env.DB.prepare("SELECT id FROM chats WHERE type = 'direct' AND direct_key = ?")
    .bind(key)
    .first();
  if (existing) {
    return Number(existing.id);
  }

  const ts = nowMs();
  try {
    const created = await env.DB.prepare(
      "INSERT INTO chats (type, name, created_by, direct_key, created_at) VALUES ('direct', NULL, ?, ?, ?)"
    )
      .bind(user1, key, ts)
      .run();
    const chatId = Number(created.meta.last_row_id);
    await env.DB.prepare(
      "INSERT INTO chat_members (chat_id, username, role, joined_at) VALUES (?, ?, 'member', ?), (?, ?, 'member', ?)"
    )
      .bind(chatId, user1, ts, chatId, user2, ts)
      .run();
    return chatId;
  } catch {
    const raceWinner = await env.DB.prepare(
      "SELECT id FROM chats WHERE type = 'direct' AND direct_key = ? LIMIT 1"
    )
      .bind(key)
      .first();
    if (!raceWinner) {
      throw new Error("Nepodařilo se vytvořit soukromý chat.");
    }
    return Number(raceWinner.id);
  }
}

function sortedPair(a, b) {
  return a < b ? { a, b } : { a: b, b: a };
}

function directKey(a, b) {
  const p = sortedPair(a, b);
  return `${p.a}::${p.b}`;
}

async function sendCodeEmail(env, { username, email, code }) {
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
  const issuedAt = nowMs();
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
  if (nowMs() - issuedAt > maxAgeMs) {
    return false;
  }
  const expected = await hmacHex(`${tokenUsername}.${issuedAtRaw}`, secret);
  return timingSafeEqualHex(expected, signature);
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

function normalizeUserCode(value) {
  if (typeof value !== "string") {
    return "";
  }
  const clean = value.trim().toUpperCase();
  if (!/^[A-Z0-9]{8}$/.test(clean)) {
    return "";
  }
  return clean;
}

function generateVerifyCode() {
  const n = Math.floor(Math.random() * 1000000);
  return String(n).padStart(6, "0");
}

function generateUserCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let out = "";
  for (let i = 0; i < 8; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function randomHex(bytes) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return bytesToHex(arr);
}

function bytesToHex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function safeJsonParse(raw) {
  try {
    return JSON.parse(raw);
  } catch {
    return {};
  }
}

function renderHtml() {
  return `<!DOCTYPE html>
<html lang="cs">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta name="theme-color" content="#111b21" />
  <meta name="apple-mobile-web-app-capable" content="yes" />
  <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
  <meta name="apple-mobile-web-app-title" content="TheChattingPlatform" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" href="/icon.svg" type="image/svg+xml" />
  <link rel="apple-touch-icon" href="/icon.svg" />
  <title>TheChattingPlatform</title>
  <style>
    :root {
      --bg: #0f141b;
      --panel: #202c33;
      --panel-2: #2a3942;
      --text: #e9edef;
      --muted: #9fb3c1;
      --accent: #00a884;
      --accent-2: #128c7e;
      --danger: #f15c6d;
      --border: #2f3d45;
      --chat-bg: #111b21;
      --my-bubble: #005c4b;
      --other-bubble: #202c33;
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
      max-width: 430px;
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
    .form { display: grid; gap: 10px; }
    input, button {
      border-radius: 8px;
      border: 1px solid #3f4b52;
      background: #18242a;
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
    .status { font-size: 13px; color: var(--muted); min-height: 18px; }
    .status.error { color: var(--danger); }
    .status.success { color: var(--accent); }

    .layout {
      display: grid;
      grid-template-columns: 330px 1fr;
      height: 100vh;
    }
    .sidebar {
      background: var(--panel);
      border-right: 1px solid var(--border);
      display: grid;
      grid-template-rows: auto auto auto 1fr auto;
      min-height: 0;
    }
    .section { padding: 10px 12px; border-bottom: 1px solid var(--border); }
    .profile {
      display: grid;
      grid-template-columns: 46px 1fr auto;
      gap: 10px;
      align-items: center;
    }
    .avatar {
      width: 46px;
      height: 46px;
      border-radius: 50%;
      background: #3a4b55;
      object-fit: cover;
    }
    .muted { color: var(--muted); font-size: 12px; }
    .small-btn {
      background: #33434d;
      font-size: 12px;
      padding: 7px 8px;
    }
    .call-btn {
      background: #1fa855;
    }
    .danger { background: var(--danger); }
    .section-title {
      font-size: 12px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.06em;
      margin-bottom: 8px;
    }
    .list { display: grid; gap: 6px; max-height: 160px; overflow: auto; }
    .friend-item, .chat-item {
      background: var(--panel-2);
      border-radius: 8px;
      border: 1px solid transparent;
      padding: 8px;
      font-size: 13px;
    }
    .chat-item {
      cursor: pointer;
      display: grid;
      gap: 4px;
    }
    .chat-item.active { border-color: var(--accent); }
    .chat-item:hover {
      border-color: #3a5663;
      transform: translateY(-1px);
      transition: all 0.15s ease;
    }
    .friend-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }
    .dot {
      width: 8px; height: 8px; border-radius: 50%;
      background: #617985;
      display: inline-block;
      margin-right: 6px;
    }
    .dot.online { background: #34b7a7; }
    .main {
      background: var(--chat-bg);
      display: grid;
      grid-template-rows: auto 1fr auto;
      min-height: 0;
    }
    .main-header {
      border-bottom: 1px solid var(--border);
      padding: 10px 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      background: linear-gradient(180deg, #1d2b32 0%, #18252b 100%);
    }
    .sync-pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 11px;
      padding: 3px 8px;
      border-radius: 999px;
      border: 1px solid #2e424b;
      background: #203039;
      color: #c8d6dd;
      margin-top: 4px;
      white-space: nowrap;
    }
    .sync-pill.online {
      border-color: #235b45;
      background: #1d4335;
      color: #b7f5d3;
    }
    .sync-pill.syncing {
      border-color: #3a5663;
      background: #233740;
      color: #d3e2ea;
    }
    .sync-pill.offline {
      border-color: #6a2a3a;
      background: #44222a;
      color: #ffd2dc;
    }
    .messages {
      overflow: auto;
      padding: 14px;
      display: grid;
      gap: 8px;
      align-content: start;
    }
    .msg {
      max-width: min(680px, 85%);
      border-radius: 8px;
      padding: 8px 10px;
      border: 1px solid #2a3c45;
      white-space: pre-wrap;
      word-break: break-word;
    }
    .msg.mine {
      justify-self: end;
      background: var(--my-bubble);
    }
    .msg.other {
      justify-self: start;
      background: var(--other-bubble);
    }
    .msg-meta { font-size: 11px; color: var(--muted); margin-bottom: 4px; }
    .composer {
      border-top: 1px solid var(--border);
      padding: 10px;
      display: flex;
      gap: 8px;
      background: #18252b;
    }
    .composer input {
      flex: 1;
      background: #233138;
    }
    .modal-layer {
      position: fixed;
      inset: 0;
      background: rgba(0, 0, 0, 0.6);
      display: grid;
      place-items: center;
      z-index: 20;
      padding: 16px;
    }
    .modal-card {
      width: 100%;
      max-width: 440px;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 14px;
    }
    .modal-title {
      font-weight: 700;
      margin-bottom: 10px;
    }
    .modal-content {
      display: grid;
      gap: 8px;
      margin-bottom: 12px;
    }
    .modal-actions {
      display: flex;
      justify-content: flex-end;
      gap: 8px;
    }
    .toast-wrap {
      position: fixed;
      top: 14px;
      right: 14px;
      z-index: 25;
      display: grid;
      gap: 8px;
      width: min(440px, calc(100vw - 28px));
    }
    .toast {
      border-radius: 10px;
      padding: 10px 12px;
      border: 1px solid var(--border);
      background: #1e2b33;
      color: var(--text);
      font-size: 13px;
    }
    .toast.error {
      background: #44222a;
      border-color: #6a2a3a;
    }
    .call-window {
      position: fixed;
      right: 14px;
      bottom: 14px;
      z-index: 30;
      width: min(390px, calc(100vw - 28px));
      max-height: calc(100vh - 28px);
      background: #162227;
      border: 1px solid #2d424d;
      border-radius: 12px;
      padding: 12px;
      display: grid;
      gap: 10px;
      box-shadow: 0 12px 30px rgba(0,0,0,0.35);
      overflow: auto;
    }
    .call-window-title { font-weight: 700; }
    .call-window-status { font-size: 13px; color: var(--muted); }
    .call-window-actions {
      display: flex;
      gap: 8px;
      justify-content: flex-end;
      flex-wrap: wrap;
    }
    .call-participants {
      background: #0f191d;
      border: 1px solid #2c3f49;
      border-radius: 10px;
      padding: 8px;
      display: grid;
      gap: 6px;
      max-height: 170px;
      overflow: auto;
    }
    .call-participant {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 13px;
      gap: 10px;
    }
    .call-state {
      font-size: 11px;
      color: var(--muted);
      background: #21323a;
      border-radius: 999px;
      padding: 2px 8px;
      text-transform: uppercase;
    }
    .call-state.connected {
      color: #b4ffd8;
      background: #1d4d3a;
    }
    #remoteAudio, #localAudio { display: none; }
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
      <div class="section profile">
        <img id="myAvatar" class="avatar" />
        <div>
          <div id="myUsername"></div>
          <div class="muted">ID: <span id="myCode"></span></div>
        </div>
        <button id="setAvatarBtn" class="small-btn">Avatar</button>
      </div>
      <div class="section">
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button id="addFriendBtn" class="small-btn">+ Přítel</button>
          <button id="newGroupBtn" class="small-btn">+ Skupina</button>
          <button id="deleteAccountBtn" class="small-btn danger">Smazat účet</button>
        </div>
      </div>
      <div class="section">
        <div class="section-title">Žádosti</div>
        <div id="requestsList" class="list"></div>
      </div>
      <div class="section" style="min-height:0;">
        <div class="section-title">Chaty</div>
        <div id="chatList" class="list" style="max-height:unset; min-height:0;"></div>
      </div>
      <div class="section">
        <button id="logoutBtn" class="small-btn" style="width:100%;">Odhlásit</button>
      </div>
    </aside>

    <main class="main">
      <div class="main-header">
        <div>
          <div id="chatTitle">Vyber chat</div>
          <div id="chatSubtitle" class="muted"></div>
          <div id="syncPill" class="sync-pill syncing">Připojování…</div>
        </div>
        <div style="display:flex; gap:8px;">
          <button id="inviteBtn" class="small-btn hidden">Pozvat</button>
          <button id="manageRoleBtn" class="small-btn hidden">Role</button>
          <button id="deleteGroupBtn" class="small-btn danger hidden">Smazat skupinu</button>
          <button id="callBtn" class="small-btn call-btn">📞</button>
        </div>
      </div>
      <div id="messages" class="messages"></div>
      <form id="sendForm" class="composer">
        <input id="messageInput" maxlength="2000" placeholder="Napiš zprávu..." />
        <button type="submit">Odeslat</button>
      </form>
    </main>
  </div>

  <div id="modalLayer" class="modal-layer hidden">
    <div class="modal-card">
      <div id="modalTitle" class="modal-title"></div>
      <form id="modalForm">
        <div id="modalContent" class="modal-content"></div>
        <div class="modal-actions">
          <button id="modalCancelBtn" type="button" class="small-btn">Zrušit</button>
          <button id="modalSubmitBtn" type="submit" class="small-btn">Potvrdit</button>
        </div>
      </form>
    </div>
  </div>

  <div id="toastWrap" class="toast-wrap"></div>

  <div id="callWindow" class="call-window hidden">
    <div class="call-window-title" id="callWindowTitle">Hovor</div>
    <div class="call-window-status" id="callWindowStatus"></div>
    <div id="jitsiContainer" style="width:100%; min-height:300px; border-radius:10px; overflow:hidden; background:#0f191d;" class="hidden"></div>
    <div id="callParticipants" class="call-participants hidden"></div>
    <div class="call-window-actions">
      <button id="callAcceptBtn" class="small-btn hidden">Připojit se</button>
      <button id="callDeclineBtn" class="small-btn danger hidden">Zamítnout</button>
      <button id="callMuteBtn" class="small-btn hidden">Ztlumit mikrofon</button>
      <button id="callEndBtn" class="small-btn danger hidden">Ukončit hovor</button>
    </div>
  </div>
  <script src="https://meet.jit.si/external_api.js"></script>

  <script>
    const authView = document.getElementById("authView");
    const chatView = document.getElementById("chatView");
    const authStatus = document.getElementById("authStatus");
    const messagesEl = document.getElementById("messages");
    const chatListEl = document.getElementById("chatList");
    const requestsListEl = document.getElementById("requestsList");
    const syncPill = document.getElementById("syncPill");
    const callWindow = document.getElementById("callWindow");
    const callWindowTitle = document.getElementById("callWindowTitle");
    const callWindowStatus = document.getElementById("callWindowStatus");
    const callParticipants = document.getElementById("callParticipants");
    const jitsiContainer = document.getElementById("jitsiContainer");
    const callAcceptBtn = document.getElementById("callAcceptBtn");
    const callDeclineBtn = document.getElementById("callDeclineBtn");
    const callMuteBtn = document.getElementById("callMuteBtn");
    const callEndBtn = document.getElementById("callEndBtn");
    const modalLayer = document.getElementById("modalLayer");
    const modalTitle = document.getElementById("modalTitle");
    const modalContent = document.getElementById("modalContent");
    const modalForm = document.getElementById("modalForm");
    const modalCancelBtn = document.getElementById("modalCancelBtn");
    const modalSubmitBtn = document.getElementById("modalSubmitBtn");
    const toastWrap = document.getElementById("toastWrap");
    const QUEUE_KEY_PREFIX = "chat_pending_messages_v1:";

    const state = {
      username: localStorage.getItem("chat_username") || "",
      token: localStorage.getItem("chat_token") || "",
      me: null,
      friends: [],
      chats: [],
      activeChatId: null,
      messages: [],
      pendingIncoming: [],
      pendingOutgoing: [],
      lastSignalId: 0,
      pollTimer: null,
      call: null,
      pendingInvite: null,
      lastSyncErrorAt: 0,
      syncInFlight: false,
      syncQueued: false,
      isOnline: false,
      failedSyncCount: 0,
      pendingQueue: [],
      chatSnapshots: new Map(),
      pendingIncomingSet: new Set(),
      inAppNotifsReady: false
    };

    let activeModalResolver = null;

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

    function escapeHtml(str) {
      return String(str)
        .replaceAll("&", "&amp;")
        .replaceAll("<", "&lt;")
        .replaceAll(">", "&gt;")
        .replaceAll('"', "&quot;")
        .replaceAll("'", "&#039;");
    }

    function initialsFrom(username) {
      return (username || "?").slice(0, 1).toUpperCase();
    }

    function avatarUrl(user) {
      if (user && user.avatarUrl) return user.avatarUrl;
      const initial = initialsFrom(user ? user.username : "?");
      const svg = "<svg xmlns='http://www.w3.org/2000/svg' width='96' height='96'><rect width='100%' height='100%' fill='%233a4b55'/><text x='50%' y='56%' font-size='42' text-anchor='middle' fill='white' font-family='Arial'>" + initial + "</text></svg>";
      return "data:image/svg+xml;utf8," + encodeURIComponent(svg);
    }

    function notify(message, type) {
      const el = document.createElement("div");
      el.className = "toast" + (type === "error" ? " error" : "");
      el.textContent = message;
      toastWrap.appendChild(el);
      setTimeout(() => el.remove(), 3500);
    }

    function updateSyncPill() {
      if (!syncPill) return;
      syncPill.className = "sync-pill";
      if (state.syncInFlight) {
        syncPill.classList.add("syncing");
        syncPill.textContent = "Synchronizuji…";
        return;
      }
      if (state.isOnline) {
        syncPill.classList.add("online");
        const queued = state.pendingQueue.length;
        syncPill.textContent = queued > 0 ? ("Online • čeká " + queued + " zpráv") : "Online";
        return;
      }
      syncPill.classList.add("offline");
      syncPill.textContent = "Offline • čekám na spojení";
    }

    function queueStorageKey() {
      return QUEUE_KEY_PREFIX + (state.username || "anonymous");
    }

    function persistPendingQueue() {
      try {
        localStorage.setItem(queueStorageKey(), JSON.stringify(state.pendingQueue));
      } catch {}
      updateSyncPill();
    }

    function loadPendingQueue() {
      try {
        const raw = localStorage.getItem(queueStorageKey());
        if (!raw) return;
        const parsed = JSON.parse(raw);
        if (!Array.isArray(parsed)) return;
        state.pendingQueue = parsed.filter((item) =>
          item &&
          typeof item.id === "string" &&
          Number.isInteger(Number(item.chatId)) &&
          typeof item.content === "string"
        );
      } catch {
        state.pendingQueue = [];
      }
      updateSyncPill();
    }

    function requestBrowserNotifications() {
      if (state.inAppNotifsReady) return;
      state.inAppNotifsReady = true;
      if (!("Notification" in window)) return;
      if (Notification.permission === "default") {
        Notification.requestPermission().catch(() => {});
      }
    }

    function notifyEvent(title, body) {
      notify(title + (body ? " — " + body : ""));
      if (!document.hidden) return;
      if (!("Notification" in window)) return;
      if (Notification.permission !== "granted") return;
      try {
        new Notification(title, { body });
      } catch {}
    }

    function makeClientMessageId() {
      if (window.crypto && crypto.randomUUID) {
        return "m-" + crypto.randomUUID();
      }
      return "m-" + Date.now() + "-" + Math.random().toString(36).slice(2, 12);
    }

    function queueMessageForSend(chatId, content) {
      const item = {
        id: makeClientMessageId(),
        chatId,
        content,
        createdAt: Date.now(),
      };
      state.pendingQueue.push(item);
      persistPendingQueue();
      return item;
    }

    function dropQueuedMessage(id) {
      state.pendingQueue = state.pendingQueue.filter((m) => m.id !== id);
      persistPendingQueue();
    }

    function shouldRetryQueueError(error) {
      if (!error) return true;
      if (error.status === 401) return false;
      if (error.status === 400 || error.status === 403 || error.status === 404) return false;
      return true;
    }

    async function flushPendingQueue() {
      if (!state.username || !state.token) return;
      if (state.pendingQueue.length === 0) return;

      const queueSnapshot = [...state.pendingQueue];
      for (const item of queueSnapshot) {
        try {
          await api("/api/messages", {
            username: state.username,
            token: state.token,
            chatId: item.chatId,
            content: item.content,
            clientMessageId: item.id,
          });
          dropQueuedMessage(item.id);
        } catch (error) {
          if (error && error.status === 401) {
            logout();
            return;
          }
          if (!shouldRetryQueueError(error)) {
            dropQueuedMessage(item.id);
            notify("Zprávu se nepodařilo odeslat: " + (error.message || "neznámá chyba"), "error");
          }
        }
      }
    }

    function applySyncNotifications() {
      const incomingNow = new Set((state.pendingIncoming || []).map((r) => r.username));
      if (state.pendingIncomingSet.size > 0) {
        for (const username of incomingNow) {
          if (!state.pendingIncomingSet.has(username)) {
            notifyEvent("Nová žádost o přátelství", username);
          }
        }
      }
      state.pendingIncomingSet = incomingNow;

      const nextSnapshots = new Map();
      for (const chat of state.chats) {
        const lastMessageId = chat.lastMessage && Number(chat.lastMessage.id || 0);
        nextSnapshots.set(chat.id, {
          type: chat.type,
          title: chat.title,
          lastMessageId: lastMessageId || 0,
          lastMessageUser: chat.lastMessage ? chat.lastMessage.username : "",
          lastMessageContent: chat.lastMessage ? chat.lastMessage.content : "",
        });
      }

      if (state.chatSnapshots.size > 0) {
        for (const chat of state.chats) {
          const prev = state.chatSnapshots.get(chat.id);
          const next = nextSnapshots.get(chat.id);
          if (!prev && chat.type === "group" && chat.createdBy !== state.username) {
            notifyEvent("Byl(a) jsi přidán(a) do skupiny", chat.title);
          }
          if (!prev || !next) continue;
          if (next.lastMessageId > prev.lastMessageId && next.lastMessageUser && next.lastMessageUser !== state.username) {
            notifyEvent("Nová zpráva", chat.title + " • " + next.lastMessageUser);
          }
        }
      }

      state.chatSnapshots = nextSnapshots;
    }

    function showModal({ title, bodyHtml, submitText = "Potvrdit", cancelText = "Zrušit", danger = false, hideCancel = false }) {
      if (activeModalResolver) {
        activeModalResolver({ ok: false, values: {} });
      }
      modalTitle.textContent = title;
      modalContent.innerHTML = bodyHtml;
      modalSubmitBtn.textContent = submitText;
      modalCancelBtn.textContent = cancelText;
      modalSubmitBtn.classList.toggle("danger", !!danger);
      modalCancelBtn.classList.toggle("hidden", !!hideCancel);
      modalLayer.classList.remove("hidden");

      return new Promise((resolve) => {
        activeModalResolver = resolve;
        const firstInput = modalContent.querySelector("input,textarea,select");
        if (firstInput) firstInput.focus();
      });
    }

    function closeModal(result) {
      modalLayer.classList.add("hidden");
      const resolver = activeModalResolver;
      activeModalResolver = null;
      if (resolver) resolver(result || { ok: false, values: {} });
    }

    modalForm.addEventListener("submit", (e) => {
      e.preventDefault();
      const formData = new FormData(modalForm);
      const values = {};
      for (const [k, v] of formData.entries()) values[k] = String(v);
      closeModal({ ok: true, values });
    });
    modalCancelBtn.addEventListener("click", () => closeModal({ ok: false, values: {} }));

    async function askText({ title, label, name, placeholder = "", value = "", submitText = "Potvrdit", danger = false }) {
      const res = await showModal({
        title,
        submitText,
        danger,
        bodyHtml: '<label class="muted">' + escapeHtml(label) + '</label><input name="' + escapeHtml(name) + '" placeholder="' + escapeHtml(placeholder) + '" value="' + escapeHtml(value) + '" />'
      });
      if (!res.ok) return null;
      return (res.values[name] || "").trim();
    }

    async function askForm({ title, submitText, bodyHtml, danger = false }) {
      const res = await showModal({ title, submitText, bodyHtml, danger });
      return res.ok ? res.values : null;
    }

    async function askConfirm({ title, message, submitText = "Potvrdit", danger = true }) {
      const res = await showModal({
        title,
        submitText,
        danger,
        bodyHtml: '<div>' + escapeHtml(message) + '</div>'
      });
      return !!res.ok;
    }

    async function api(path, payload) {
      const res = await fetch(path, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload || {})
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        const error = new Error(data.error || "API chyba");
        error.status = res.status;
        throw error;
      }
      return data;
    }

    function currentChat() {
      return state.chats.find((c) => c.id === state.activeChatId) || null;
    }

    function ensureLoggedIn() {
      if (!state.username || !state.token) {
        throw new Error("Nejsi přihlášen.");
      }
    }

    function renderCallParticipants(items) {
      if (!items || items.length === 0) {
        callParticipants.classList.add("hidden");
        callParticipants.innerHTML = "";
        return;
      }
      callParticipants.classList.remove("hidden");
      callParticipants.innerHTML = "";
      items.forEach((item) => {
        const row = document.createElement("div");
        row.className = "call-participant";
        const stateClass = item.state === "connected" ? "connected" : "";
        row.innerHTML =
          '<div>' + escapeHtml(item.name) + '</div>' +
          '<div class="call-state ' + stateClass + '">' + escapeHtml(item.stateLabel) + "</div>";
        callParticipants.appendChild(row);
      });
    }

    function setCallWindowState(config) {
      if (!config) {
        callWindow.classList.add("hidden");
        callParticipants.classList.add("hidden");
        jitsiContainer.classList.add("hidden");
        return;
      }
      callWindow.classList.remove("hidden");
      callWindowTitle.textContent = config.title || "Hovor";
      callWindowStatus.textContent = config.status || "";
      callAcceptBtn.classList.toggle("hidden", !config.showAccept);
      callDeclineBtn.classList.toggle("hidden", !config.showDecline);
      callMuteBtn.classList.toggle("hidden", !config.showMute);
      callEndBtn.classList.toggle("hidden", !config.showEnd);
      jitsiContainer.classList.toggle("hidden", !config.showJitsi);
      if (config.muted !== undefined) {
        callMuteBtn.textContent = config.muted ? "Zapnout mikrofon" : "Vypnout mikrofon";
      }
      renderCallParticipants(config.participants || []);
    }

    function renderCallWindow() {
      if (state.pendingInvite) {
        const isGroup = !!state.pendingInvite.group;
        setCallWindowState({
          title: isGroup ? "Skupinový hovor" : "Příchozí hovor",
          status: isGroup
            ? (state.pendingInvite.fromUser + " spustil hovor. Chceš se účastnit?")
            : (state.pendingInvite.fromUser + " ti volá."),
          showAccept: true,
          showDecline: true,
          showMute: false,
          showEnd: false,
          showJitsi: false,
          participants: []
        });
        return;
      }
      if (!state.call) {
        setCallWindowState(null);
        return;
      }
      const participants = Object.values(state.call.participants || {}).sort((a, b) =>
        a.username.localeCompare(b.username)
      );
      const connectedCount = participants.filter((p) => p.state === "connected").length;
      const isConnected = connectedCount > 0;
      setCallWindowState({
        title: state.call.isGroup ? "Skupinový hovor" : "Hovor",
        status: isConnected
          ? ("Hovor probíhá • připojeno: " + connectedCount)
          : "Připojování...",
        showAccept: false,
        showDecline: false,
        showMute: true,
        showEnd: true,
        showJitsi: true,
        muted: !!state.call.muted,
        participants: participants.map((p) => ({
          name: p.username === state.username ? p.username + " (ty)" : p.username,
          state: p.state === "connected" ? "connected" : "connecting",
          stateLabel:
            p.state === "connected" ? "připojen" : p.state === "invited" ? "pozván" : "odpojen"
        }))
      });
    }

    async function syncNow() {
      if (state.syncInFlight) {
        state.syncQueued = true;
        return;
      }
      state.syncInFlight = true;
      updateSyncPill();
      try {
        ensureLoggedIn();
        const data = await api("/api/sync", {
          username: state.username,
          token: state.token,
          activeChatId: state.activeChatId || 0,
          sinceSignalId: state.lastSignalId || 0
        });

        state.me = data.me;
        state.friends = data.friends || [];
        state.chats = data.chats || [];
        state.pendingIncoming = data.pendingIncoming || [];
        state.pendingOutgoing = data.pendingOutgoing || [];
        state.messages = data.messages || [];
        state.lastSignalId = data.lastSignalId || state.lastSignalId;
        state.isOnline = true;
        state.failedSyncCount = 0;

        if (!state.activeChatId && state.chats.length > 0) {
          state.activeChatId = state.chats[0].id;
          state.syncQueued = true;
        }
        if (state.activeChatId && !state.chats.find((c) => c.id === state.activeChatId)) {
          state.activeChatId = state.chats[0] ? state.chats[0].id : null;
          state.messages = [];
        }

        applySyncNotifications();
        renderProfile();
        renderRequests();
        renderChats(data.activeChat);
        renderMessages();
        await flushPendingQueue();
        await handleSignals(data.signals || []);
        renderCallWindow();
      } catch (err) {
        state.failedSyncCount += 1;
        if (err && err.status === 401) {
          logout();
          return;
        }
        state.isOnline = false;
        const msg = String(err.message || "");
        const now = Date.now();
        if (now - state.lastSyncErrorAt > 6000) {
          state.lastSyncErrorAt = now;
          notify("Sync chyba: " + msg, "error");
        }
      } finally {
        state.syncInFlight = false;
        updateSyncPill();
        if (state.syncQueued) {
          state.syncQueued = false;
          syncNow();
        }
      }
    }

    function renderProfile() {
      if (!state.me) return;
      document.getElementById("myUsername").textContent = state.me.username;
      document.getElementById("myCode").textContent = state.me.userCode;
      document.getElementById("myAvatar").src = avatarUrl(state.me);
    }

    function renderRequests() {
      requestsListEl.innerHTML = "";
      if (state.pendingIncoming.length === 0 && state.pendingOutgoing.length === 0) {
        const empty = document.createElement("div");
        empty.className = "muted";
        empty.textContent = "Bez žádostí";
        requestsListEl.appendChild(empty);
      }
      state.pendingIncoming.forEach((req) => {
        const row = document.createElement("div");
        row.className = "friend-item";
        row.innerHTML =
          "<div><strong>" + escapeHtml(req.username) + "</strong> <span class='muted'>(" + escapeHtml(req.userCode) + ")</span></div>" +
          "<div style='display:flex; gap:6px; margin-top:6px;'><button class='small-btn' data-act='accept'>Přijmout</button><button class='small-btn danger' data-act='reject'>Odmítnout</button></div>";
        row.querySelector("[data-act='accept']").addEventListener("click", async () => {
          try {
            await api("/api/friends/respond", {
              username: state.username,
              token: state.token,
              requesterUsername: req.username,
              action: "accept"
            });
            await syncNow();
            notify("Žádost přijata.");
          } catch (err) {
            notify(err.message, "error");
          }
        });
        row.querySelector("[data-act='reject']").addEventListener("click", async () => {
          try {
            await api("/api/friends/respond", {
              username: state.username,
              token: state.token,
              requesterUsername: req.username,
              action: "reject"
            });
            await syncNow();
            notify("Žádost odmítnuta.");
          } catch (err) {
            notify(err.message, "error");
          }
        });
        requestsListEl.appendChild(row);
      });

      state.pendingOutgoing.forEach((req) => {
        const row = document.createElement("div");
        row.className = "friend-item";
        row.innerHTML = "<div><strong>" + escapeHtml(req.username) + "</strong> <span class='muted'>(čeká na potvrzení)</span></div>";
        requestsListEl.appendChild(row);
      });
    }

    function renderChats(activeChatInfo) {
      chatListEl.innerHTML = "";
      state.chats.forEach((chat) => {
        const el = document.createElement("div");
        el.className = "chat-item" + (chat.id === state.activeChatId ? " active" : "");
        const subtitle = chat.type === "direct"
          ? ((chat.peer && chat.peer.online ? "online" : "offline") + " • " + (chat.peer ? chat.peer.userCode : ""))
          : "skupina";
        el.innerHTML =
          "<div><strong>" + escapeHtml(chat.title) + "</strong></div>" +
          "<div class='muted'>" + escapeHtml(subtitle) + "</div>";
        el.addEventListener("click", async () => {
          state.activeChatId = chat.id;
          await syncNow();
        });
        chatListEl.appendChild(el);
      });

      const active = currentChat();
      document.getElementById("chatTitle").textContent = active ? active.title : "Vyber chat";
      document.getElementById("chatSubtitle").textContent = active
        ? (active.type === "direct"
          ? (active.peer ? "Soukromý chat • " + active.peer.userCode : "Soukromý chat")
          : "Skupina")
        : "";

      const inviteBtn = document.getElementById("inviteBtn");
      const manageRoleBtn = document.getElementById("manageRoleBtn");
      const deleteGroupBtn = document.getElementById("deleteGroupBtn");
      inviteBtn.classList.toggle("hidden", !(active && active.type === "group"));
      manageRoleBtn.classList.toggle("hidden", !(active && active.type === "group" && active.isOwner));
      deleteGroupBtn.classList.toggle("hidden", !(active && active.type === "group" && active.isOwner));

      if (activeChatInfo && activeChatInfo.type === "group") {
        const memberNames = (activeChatInfo.members || [])
          .map((m) => m.username + (m.role === "owner" ? " (owner)" : m.role === "admin" ? " (admin)" : ""))
          .join(", ");
        document.getElementById("chatSubtitle").textContent =
          "Skupina • tvoje role: " + (activeChatInfo.myRole || "member") + " • " + memberNames;
      }
    }

    function renderMessages() {
      const shouldStickToBottom =
        messagesEl.scrollTop + messagesEl.clientHeight >= messagesEl.scrollHeight - 80;
      messagesEl.innerHTML = "";
      const serverMessages = [...state.messages];
      const queuedMessages = state.activeChatId
        ? state.pendingQueue
            .filter((m) => Number(m.chatId) === Number(state.activeChatId))
            .map((m) => ({
              id: m.id,
              chat_id: m.chatId,
              username: state.username,
              content: m.content,
              created_at: m.createdAt,
              pending: true,
            }))
        : [];
      const allMessages = [...serverMessages, ...queuedMessages].sort(
        (a, b) => Number(a.created_at || 0) - Number(b.created_at || 0)
      );

      allMessages.forEach((m) => {
        const mine = m.username === state.username;
        const el = document.createElement("div");
        el.className = "msg " + (mine ? "mine" : "other");
        const dt = new Date(Number(m.created_at || 0));
        const pendingLabel = m.pending ? " • odesílá se…" : "";
        el.innerHTML =
          "<div class='msg-meta'>" +
          escapeHtml(m.username) +
          " • " +
          escapeHtml(dt.toLocaleString("cs-CZ")) +
          pendingLabel +
          "</div>" +
          "<div>" +
          escapeHtml(m.content) +
          "</div>";
        messagesEl.appendChild(el);
      });
      if (shouldStickToBottom) {
        messagesEl.scrollTop = messagesEl.scrollHeight;
      }
    }

    function logout() {
      if (state.pollTimer) clearInterval(state.pollTimer);
      endCallLocal();
      localStorage.removeItem("chat_username");
      localStorage.removeItem("chat_token");
      localStorage.removeItem(queueStorageKey());
      location.reload();
    }

    function newCallState({ chatId, callToken, isGroup, host, hostUser, roomName }) {
      return {
        chatId,
        callToken,
        isGroup,
        host,
        hostUser,
        muted: false,
        roomName,
        api: null,
        participants: {
          [state.username]: { username: state.username, state: "connected" }
        }
      };
    }

    function randomRoomName(chatId) {
      const rnd = crypto.randomUUID().replaceAll("-", "");
      return "thechattingplatform-" + chatId + "-" + rnd.slice(0, 18);
    }

    function mountJitsi(roomName) {
      if (!state.call) return;
      if (state.call.api) return;
      if (!window.JitsiMeetExternalAPI) {
        throw new Error("Jitsi API není načtená.");
      }
      jitsiContainer.innerHTML = "";
      state.call.api = new window.JitsiMeetExternalAPI("meet.jit.si", {
        roomName,
        parentNode: jitsiContainer,
        width: "100%",
        height: 360,
        userInfo: { displayName: state.username },
        configOverwrite: {
          startWithAudioMuted: false,
          prejoinPageEnabled: false
        },
        interfaceConfigOverwrite: {
          SHOW_JITSI_WATERMARK: false
        }
      });
      state.call.api.addListener("videoConferenceJoined", async () => {
        if (!state.call) return;
        state.call.participants[state.username] = { username: state.username, state: "connected" };
        renderCallWindow();
        try {
          await sendSignal(state.call.chatId, null, "jitsi-join", {
            callToken: state.call.callToken,
            roomName: state.call.roomName
          });
        } catch {}
      });
      state.call.api.addListener("readyToClose", () => {
        if (state.call) {
          endCallRemoteAndLocal();
        }
      });
      state.call.api.addListener("audioMuteStatusChanged", (event) => {
        if (!state.call) return;
        state.call.muted = !!event.muted;
        renderCallWindow();
      });
    }

    async function sendSignal(chatId, toUsername, type, payload) {
      await api("/api/calls/signal", {
        username: state.username,
        token: state.token,
        chatId,
        toUsername: toUsername || null,
        type,
        payload
      });
    }

    async function startCall() {
      const chat = currentChat();
      if (!chat) {
        notify("Nejprve vyber chat.", "error");
        return;
      }
      if (state.call || state.pendingInvite) {
        notify("Jiný hovor už běží nebo čeká.", "error");
        return;
      }
      try {
        const isGroup = chat.type === "group";
        const callToken = crypto.randomUUID();
        const roomName = randomRoomName(chat.id);
        state.call = newCallState({
          chatId: chat.id,
          callToken,
          isGroup,
          host: true,
          hostUser: state.username,
          roomName
        });
        mountJitsi(roomName);
        await sendSignal(chat.id, null, "jitsi-start", {
          callToken,
          roomName,
          group: isGroup,
          host: state.username
        });
        notify(isGroup ? "Skupinový hovor spuštěn." : "Hovor spuštěn.");
        renderCallWindow();
      } catch (err) {
        endCallLocal();
        notify("Nepodařilo se spustit hovor: " + err.message, "error");
      }
    }

    async function acceptPendingInvite() {
      if (!state.pendingInvite) return;
      try {
        const inv = state.pendingInvite;
        state.pendingInvite = null;
        state.call = newCallState({
          chatId: inv.chatId,
          callToken: inv.callToken,
          isGroup: inv.group,
          host: false,
          hostUser: inv.fromUser,
          roomName: inv.roomName
        });
        mountJitsi(inv.roomName);
        await sendSignal(inv.chatId, null, "jitsi-join", {
          callToken: inv.callToken,
          roomName: inv.roomName
        });
        renderCallWindow();
      } catch (err) {
        state.pendingInvite = null;
        endCallLocal();
        notify("Nepodařilo se přijmout hovor: " + err.message, "error");
      }
    }

    async function declinePendingInvite() {
      if (!state.pendingInvite) return;
      const inv = state.pendingInvite;
      state.pendingInvite = null;
      try {
        await sendSignal(inv.chatId, inv.fromUser, "call-end", { callToken: inv.callToken });
      } catch {}
      renderCallWindow();
    }

    async function handleSignals(signals) {
      for (const signal of signals) {
        const payload = signal.payload || {};
        const token = payload.callToken || "";

        if (signal.type === "jitsi-start") {
          if (state.call || state.pendingInvite) continue;
          state.pendingInvite = {
            chatId: signal.chatId,
            fromUser: signal.fromUser,
            callToken: token,
            group: !!payload.group,
            roomName: payload.roomName || ""
          };
          renderCallWindow();
        } else if (signal.type === "jitsi-join") {
          if (!state.call || state.call.callToken !== token) continue;
          state.call.participants[signal.fromUser] = {
            username: signal.fromUser,
            state: "connected"
          };
          renderCallWindow();
        } else if (signal.type === "jitsi-leave") {
          if (!state.call || state.call.callToken !== token) continue;
          if (signal.fromUser !== state.username) {
            state.call.participants[signal.fromUser] = {
              username: signal.fromUser,
              state: "left"
            };
            renderCallWindow();
            notify(signal.fromUser + " opustil hovor.");
          }
        } else if (signal.type === "call-end") {
          if (state.pendingInvite && state.pendingInvite.callToken === token) {
            state.pendingInvite = null;
            renderCallWindow();
            notify("Hovor zrušen.");
            continue;
          }
          if (!state.call || (token && state.call.callToken !== token)) continue;
          endCallLocal();
          notify("Hovor ukončen.");
        }
      }
    }

    function toggleMute() {
      if (!state.call || !state.call.api) return;
      state.call.api.executeCommand("toggleAudio");
      state.call.muted = !state.call.muted;
      renderCallWindow();
    }

    async function endCallRemoteAndLocal() {
      if (state.pendingInvite) {
        await declinePendingInvite();
        return;
      }
      if (!state.call) return;
      try {
        if (state.call.host) {
          await sendSignal(state.call.chatId, null, "call-end", { callToken: state.call.callToken });
        } else {
          await sendSignal(state.call.chatId, null, "jitsi-leave", {
            callToken: state.call.callToken,
            roomName: state.call.roomName
          });
        }
      } catch {}
      endCallLocal();
    }

    function endCallLocal() {
      if (state.call) {
        try { state.call.api && state.call.api.dispose(); } catch {}
      }
      jitsiContainer.innerHTML = "";
      state.call = null;
      state.pendingInvite = null;
      renderCallWindow();
    }

    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    callAcceptBtn.addEventListener("click", acceptPendingInvite);
    callDeclineBtn.addEventListener("click", declinePendingInvite);
    callMuteBtn.addEventListener("click", toggleMute);
    callEndBtn.addEventListener("click", endCallRemoteAndLocal);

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
        state.pendingQueue = [];
        state.chatSnapshots = new Map();
        state.pendingIncomingSet = new Set();
        loadPendingQueue();
        requestBrowserNotifications();
        authView.classList.add("hidden");
        chatView.classList.remove("hidden");
        await syncNow();
        if (state.pollTimer) clearInterval(state.pollTimer);
        state.pollTimer = setInterval(syncNow, 2500);
      } catch (err) {
        setStatus(err.message, "error");
      }
    });

    document.getElementById("logoutBtn").addEventListener("click", logout);

    document.getElementById("addFriendBtn").addEventListener("click", async () => {
      const targetCode = await askText({
        title: "Přidat přítele",
        label: "Zadej 8místný kód uživatele",
        name: "targetCode",
        placeholder: "Např. AB12CD34",
        submitText: "Odeslat žádost"
      });
      if (!targetCode) return;
      try {
        await api("/api/friends/request", {
          username: state.username,
          token: state.token,
          targetCode
        });
        await syncNow();
        notify("Žádost odeslána.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("newGroupBtn").addEventListener("click", async () => {
      const values = await askForm({
        title: "Nová skupina",
        submitText: "Vytvořit",
        bodyHtml:
          '<label class="muted">Název skupiny</label><input name="name" placeholder="Název skupiny" />' +
          '<label class="muted">Kódy přátel (oddělené čárkou, volitelné)</label><input name="inviteCodes" placeholder="AB12CD34, EF56GH78" />'
      });
      if (!values) return;
      const name = (values.name || "").trim();
      const inviteCodes = (values.inviteCodes || "")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      if (!name) {
        notify("Název skupiny je povinný.", "error");
        return;
      }
      try {
        const data = await api("/api/groups/create", {
          username: state.username,
          token: state.token,
          name,
          inviteCodes
        });
        state.activeChatId = data.chatId;
        await syncNow();
        notify("Skupina vytvořena.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("inviteBtn").addEventListener("click", async () => {
      const chat = currentChat();
      if (!chat || chat.type !== "group") return;
      const targetCode = await askText({
        title: "Pozvat do skupiny",
        label: "Kód přítele",
        name: "targetCode",
        placeholder: "AB12CD34",
        submitText: "Pozvat"
      });
      if (!targetCode) return;
      try {
        await api("/api/groups/invite", {
          username: state.username,
          token: state.token,
          chatId: chat.id,
          targetCode
        });
        await syncNow();
        notify("Pozvánka odeslána.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("manageRoleBtn").addEventListener("click", async () => {
      const chat = currentChat();
      if (!chat || chat.type !== "group") return;
      const values = await askForm({
        title: "Správa role",
        submitText: "Uložit roli",
        bodyHtml:
          '<label class="muted">Username člena skupiny</label><input name="targetUsername" placeholder="např. Pepa123" />' +
          '<label class="muted">Role</label><select name="role"><option value="member">member</option><option value="admin">admin</option></select>'
      });
      if (!values) return;
      const targetUsername = (values.targetUsername || "").trim();
      const role = (values.role || "").trim();
      if (!targetUsername || !role) {
        notify("Vyplň username i roli.", "error");
        return;
      }
      try {
        await api("/api/groups/role", {
          username: state.username,
          token: state.token,
          chatId: chat.id,
          targetUsername,
          role
        });
        await syncNow();
        notify("Role aktualizována.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("deleteGroupBtn").addEventListener("click", async () => {
      const chat = currentChat();
      if (!chat || chat.type !== "group") return;
      const ok = await askConfirm({
        title: "Smazat skupinu",
        message: "Opravdu smazat skupinu? Tato akce je nevratná.",
        submitText: "Smazat"
      });
      if (!ok) return;
      try {
        await api("/api/groups/delete", {
          username: state.username,
          token: state.token,
          chatId: chat.id
        });
        state.activeChatId = null;
        await syncNow();
        notify("Skupina smazána.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("setAvatarBtn").addEventListener("click", async () => {
      const next = await askText({
        title: "Profilová fotka",
        label: "URL obrázku (https://... nebo data:image)",
        name: "avatarUrl",
        value: state.me && state.me.avatarUrl ? state.me.avatarUrl : "",
        submitText: "Uložit"
      });
      if (next === null) return;
      try {
        await api("/api/profile", {
          username: state.username,
          token: state.token,
          avatarUrl: next
        });
        await syncNow();
        notify("Profil aktualizován.");
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("deleteAccountBtn").addEventListener("click", async () => {
      const ok = await askConfirm({
        title: "Smazání účtu",
        message: "Poslat e-mail s potvrzovacím kódem pro smazání účtu?",
        submitText: "Poslat kód"
      });
      if (!ok) return;
      try {
        await api("/api/account/delete/request", {
          username: state.username,
          token: state.token
        });
        const code = await askText({
          title: "Potvrzení smazání",
          label: "Zadej 6místný kód z e-mailu",
          name: "code",
          placeholder: "123456",
          submitText: "Smazat účet",
          danger: true
        });
        if (!code) return;
        await api("/api/account/delete/confirm", {
          username: state.username,
          token: state.token,
          code
        });
        notify("Účet byl smazán.");
        logout();
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("sendForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const chat = currentChat();
      if (!chat) {
        notify("Vyber chat.", "error");
        return;
      }
      const input = document.getElementById("messageInput");
      const content = input.value.trim();
      if (!content) return;
      try {
        const queuedItem = queueMessageForSend(chat.id, content);
        input.value = "";
        renderMessages();
        await flushPendingQueue();
        if (state.pendingQueue.some((m) => m.id === queuedItem.id)) {
          notify("Zpráva čeká na spojení a odešle se automaticky.");
        } else {
          await syncNow();
        }
      } catch (err) {
        notify(err.message, "error");
      }
    });

    document.getElementById("callBtn").addEventListener("click", startCall);

    if ("serviceWorker" in navigator) {
      window.addEventListener("load", () => {
        navigator.serviceWorker.register("/sw.js").catch(() => {});
      });
    }

    window.addEventListener("beforeunload", () => {
      if (state.call) endCallLocal();
    });

    loadPendingQueue();
    updateSyncPill();

    if (state.username && state.token) {
      requestBrowserNotifications();
      authView.classList.add("hidden");
      chatView.classList.remove("hidden");
      syncNow();
      state.pollTimer = setInterval(syncNow, 2500);
    }
  </script>
</body>
</html>`;
}

function renderManifest() {
  return JSON.stringify({
    name: "TheChattingPlatform",
    short_name: "TheChat",
    start_url: "/",
    scope: "/",
    display: "standalone",
    orientation: "portrait-primary",
    background_color: "#0f141b",
    theme_color: "#111b21",
    description: "Soukromý chat a skupinová komunikace s hovory.",
    icons: [
      {
        src: "/icon.svg",
        sizes: "any",
        type: "image/svg+xml",
        purpose: "any",
      },
    ],
  });
}

function renderServiceWorker() {
  return `const CACHE_NAME = "thechattingplatform-v1";
const PRECACHE_URLS = ["/", "/manifest.webmanifest", "/icon.svg"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((key) => key !== CACHE_NAME)
          .map((key) => caches.delete(key))
      )
    ).then(() => self.clients.claim())
  );
});

function canCache(pathname, contentType) {
  if (pathname.startsWith("/api/")) return false;
  if (pathname === "/") return true;
  if (pathname === "/manifest.webmanifest") return true;
  if (pathname === "/icon.svg") return true;
  return contentType.includes("javascript") || contentType.includes("css") || contentType.includes("image/");
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET") return;
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  event.respondWith(
    (async () => {
      const cache = await caches.open(CACHE_NAME);
      const cached = await cache.match(request);

      const networkPromise = fetch(request)
        .then((response) => {
          if (response && response.ok && canCache(url.pathname, response.headers.get("content-type") || "")) {
            cache.put(request, response.clone());
          }
          return response;
        })
        .catch(() => null);

      if (cached) {
        return cached;
      }

      const network = await networkPromise;
      if (network) {
        return network;
      }

      return new Response("Offline", {
        status: 503,
        headers: { "content-type": "text/plain; charset=utf-8" },
      });
    })()
  );
});
`;
}

function renderAppIconSvg() {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="512" height="512" viewBox="0 0 512 512">
  <defs>
    <linearGradient id="g" x1="0" x2="1" y1="0" y2="1">
      <stop offset="0%" stop-color="#128c7e"/>
      <stop offset="100%" stop-color="#0f6f63"/>
    </linearGradient>
  </defs>
  <rect x="36" y="36" width="440" height="440" rx="120" fill="url(#g)"/>
  <path d="M167 164h178c18 0 33 15 33 33v84c0 18-15 33-33 33h-87l-63 54c-8 7-20 1-20-10v-44h-8c-18 0-33-15-33-33v-84c0-18 15-33 33-33z" fill="#ffffff"/>
  <path d="M228 230h56a12 12 0 1 1 0 24h-56a12 12 0 1 1 0-24zm0 48h104a12 12 0 1 1 0 24H228a12 12 0 1 1 0-24z" fill="#128c7e"/>
</svg>`;
}
