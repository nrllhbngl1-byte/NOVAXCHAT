const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const http = require("http");
const express = require("express");
const { Server } = require("socket.io");

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const STATE_FILE = path.join(DATA_DIR, "state.json");
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;

const VALID_ROLES = new Set([
  "Kurucu",
  "Yönetici",
  "Moderatör",
  "DJ / Yayın",
  "VIP Üye",
  "Kayıtlı Üye",
  "Misafir Üye"
]);

const DJ_ROLES = new Set(["Kurucu", "Yönetici", "Moderatör", "DJ / Yayın"]);
const MOD_ROLES = new Set(["Kurucu", "Yönetici", "Moderatör"]);
const FULL_ADMIN_ROLES = new Set(["Kurucu", "Yönetici"]);

function normalizeRoleName(roleVal) {
  const raw = String(roleVal || "").trim().toLowerCase();
  if (raw === "kurucu") return "Kurucu";
  if (raw === "yönetici" || raw === "yonetici") return "Yönetici";
  if (raw === "moderatör" || raw === "moderator") return "Moderatör";
  if (raw === "dj / yayın" || raw === "dj" || raw === "yayıncı" || raw === "yayinci") return "DJ / Yayın";
  if (raw === "vip üye" || raw === "vip uye" || raw === "vip") return "VIP Üye";
  if (raw === "kayıtlı üye" || raw === "kayitli uye" || raw === "üye" || raw === "uye") return "Kayıtlı Üye";
  return "Misafir Üye";
}

function sanitizeImageUrl(urlVal) {
  const trimmed = String(urlVal || "").trim();
  if (!trimmed || trimmed.length > 2048) return "";
  if (/^https?:\/\//i.test(trimmed) || /^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(trimmed)) {
    return trimmed;
  }
  return "";
}

function sanitizeRoomBackground(bg) {
  if (!bg || typeof bg !== "object") return null;
  const preset = ["aurora", "sunset", "cybergrid", "custom", "default"].includes(bg.preset)
    ? bg.preset
    : "custom";
  const color = HEX_COLOR_RE.test(bg.color || "") ? bg.color : "";
  const gradient = typeof bg.gradient === "string" ? bg.gradient.slice(0, 400) : "";
  const imageUrl = sanitizeImageUrl(bg.imageUrl);

  if (!color && !gradient && !imageUrl) return null;
  return { preset, color, gradient, imageUrl };
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, keyHex] = storedHash.split(":");
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  const keyBuf = Buffer.from(keyHex, "hex");
  if (derivedBuf.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, keyBuf);
}

function createToken() {
  return crypto.randomBytes(24).toString("hex");
}

function nowTimeStr() {
  return new Date().toLocaleTimeString("tr-TR", {
    hour: "2-digit",
    minute: "2-digit"
  });
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" }
});

app.use(express.json({ limit: "256kb" }));
app.use(express.static(path.join(__dirname, "public")));

const accounts = new Map();
const sessions = new Map();
const privateRooms = new Map();

let state = {
  settings: {
    preset: "midnight",
    accentColor: "#6366f1",
    surfaceColor: "#070b14",
    panelColor: "#0e1525",
    roomLocked: false,
    roomBackgrounds: {}
  }
};

function loadState() {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (fs.existsSync(STATE_FILE)) {
      const raw = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
      if (raw.settings) {
        state.settings = {
          ...state.settings,
          ...raw.settings,
          roomBackgrounds:
            raw.settings.roomBackgrounds && typeof raw.settings.roomBackgrounds === "object"
              ? raw.settings.roomBackgrounds
              : {}
        };
      }
      if (Array.isArray(raw.accounts)) {
        for (const acc of raw.accounts) {
          accounts.set(acc.id, {
            ...acc,
            role: normalizeRoleName(acc.role),
            vipColor: HEX_COLOR_RE.test(acc.vipColor || "") ? acc.vipColor : "#ff2a85"
          });
        }
      }
    }
  } catch (err) {
    console.error("Durum dosyası okunamadı:", err.message);
  }
}

function saveState() {
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const payload = {
      settings: state.settings,
      accounts: Array.from(accounts.values())
    };
    fs.writeFileSync(STATE_FILE, JSON.stringify(payload, null, 2), "utf8");
  } catch (err) {
    console.error("Durum dosyası kaydedilemedi:", err.message);
  }
}

loadState();

function getPublicSettings() {
  return {
    preset: state.settings.preset,
    accentColor: state.settings.accentColor,
    surfaceColor: state.settings.surfaceColor,
    panelColor: state.settings.panelColor,
    roomLocked: Boolean(state.settings.roomLocked),
    roomBackgrounds: state.settings.roomBackgrounds || {}
  };
}

function getAccountsSummary() {
  return Array.from(accounts.values()).map((acc) => ({
    id: acc.id,
    username: acc.username,
    role: normalizeRoleName(acc.role),
    muted: Boolean(acc.muted),
    banned: Boolean(acc.banned),
    vipColor: HEX_COLOR_RE.test(acc.vipColor || "") ? acc.vipColor : "#ff2a85"
  }));
}

function emitAdminStateToManagers() {
  const summary = {
    accounts: getAccountsSummary(),
    settings: getPublicSettings()
  };
  for (const [, s] of io.sockets.sockets) {
    if (FULL_ADMIN_ROLES.has(s.data.role)) {
      s.emit("admin-state", summary);
    }
  }
}

function getOnlineUsersList() {
  const list = [];
  for (const [id, s] of io.sockets.sockets) {
    if (!s.data || !s.data.authenticated) continue;
    list.push({
      id,
      username: s.data.username,
      role: normalizeRoleName(s.data.role),
      isGuest: Boolean(s.data.isGuest),
      accountId: s.data.accountId || null,
      room: s.data.room || "genel",
      muted: Boolean(s.data.muted),
      micActive: Boolean(s.data.micActive),
      remainingMicSeconds: typeof s.data.remainingMicSeconds === "number" ? s.data.remainingMicSeconds : 300,
      handRaised: Boolean(s.data.handRaised),
      vipColor: HEX_COLOR_RE.test(s.data.vipColor || "") ? s.data.vipColor : "#ff2a85"
    });
  }
  return list;
}

function broadcastUsers() {
  io.emit("users-update", getOnlineUsersList());
}

function findAccountByUsername(username) {
  const target = String(username || "").trim().toLowerCase();
  for (const acc of accounts.values()) {
    if (acc.username.toLowerCase() === target) return acc;
  }
  return null;
}

app.get("/api/settings", (_req, res) => {
  res.json({ ok: true, settings: getPublicSettings() });
});

app.post("/api/auth/register", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");

  if (username.length < 2 || username.length > 24) {
    return res.status(400).json({ ok: false, error: "Kullanıcı adı 2-24 karakter olmalıdır." });
  }
  if (password.length < 4) {
    return res.status(400).json({ ok: false, error: "Şifre en az 4 karakter olmalıdır." });
  }
  if (findAccountByUsername(username)) {
    return res.status(409).json({ ok: false, error: "Bu kullanıcı adı zaten kayıtlı." });
  }

  const isFirstAccount = accounts.size === 0;
  const account = {
    id: crypto.randomUUID(),
    username,
    passwordHash: hashPassword(password),
    role: isFirstAccount ? "Kurucu" : "Kayıtlı Üye",
    muted: false,
    banned: false,
    vipColor: "#ff2a85",
    createdAt: new Date().toISOString()
  };

  accounts.set(account.id, account);
  saveState();

  const sessionToken = createToken();
  sessions.set(sessionToken, {
    accountId: account.id,
    isGuest: false,
    username: account.username,
    role: account.role
  });

  res.json({
    ok: true,
    settings: getPublicSettings(),
    user: {
      sessionToken,
      accountId: account.id,
      username: account.username,
      role: account.role,
      isGuest: false,
      muted: account.muted,
      vipColor: account.vipColor
    }
  });
});

app.post("/api/auth/login", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");
  const account = findAccountByUsername(username);

  if (!account || !verifyPassword(password, account.passwordHash)) {
    return res.status(401).json({ ok: false, error: "Kullanıcı adı veya şifre hatalı." });
  }
  if (account.banned) {
    return res.status(403).json({ ok: false, error: "Bu hesap yönetim tarafından engellenmiş." });
  }

  account.role = normalizeRoleName(account.role);
  const sessionToken = createToken();
  sessions.set(sessionToken, {
    accountId: account.id,
    isGuest: false,
    username: account.username,
    role: account.role
  });

  res.json({
    ok: true,
    settings: getPublicSettings(),
    user: {
      sessionToken,
      accountId: account.id,
      username: account.username,
      role: account.role,
      isGuest: false,
      muted: Boolean(account.muted),
      vipColor: account.vipColor || "#ff2a85"
    }
  });
});

app.post("/api/auth/guest", (req, res) => {
  const rawName = String(req.body?.username || "").trim();
  const cleanBase = rawName.replace(/[^a-zA-Z0-9_çğıöşüÇĞİÖŞÜ-]/g, "").slice(0, 16);
  const suffix = Math.floor(100 + Math.random() * 900);
  const guestName = cleanBase ? `${cleanBase}_${suffix}` : `Misafir_${suffix}`;

  const sessionToken = createToken();
  sessions.set(sessionToken, {
    accountId: null,
    isGuest: true,
    username: guestName,
    role: "Misafir Üye"
  });

  res.json({
    ok: true,
    settings: getPublicSettings(),
    user: {
      sessionToken,
      accountId: null,
      username: guestName,
      role: "Misafir Üye",
      isGuest: true,
      muted: false,
      vipColor: "#ff2a85"
    }
  });
});

io.on("connection", (socket) => {
  socket.data = {
    authenticated: false,
    room: "genel",
    blockedIds: new Set(),
    micActive: false,
    remainingMicSeconds: 300,
    handRaised: false,
    vipColor: "#ff2a85"
  };

  function attemptRoomJoin(requestedRoom, password = "") {
    const cleanRoom = String(requestedRoom || "genel").trim().slice(0, 32) || "genel";
    const isManager = FULL_ADMIN_ROLES.has(socket.data.role);

    if (state.settings.roomLocked && !isManager) {
      socket.emit("room-error", { message: "Odalar şu anda yönetim tarafından kilitlenmiş." });
      return false;
    }

    const existingPass = privateRooms.get(cleanRoom);
    if (existingPass && existingPass !== String(password || "")) {
      socket.emit("room-error", { message: `#${cleanRoom} odası şifreli. Doğru şifreyi girin.` });
      return false;
    }

    if (!existingPass && String(password || "").trim()) {
      privateRooms.set(cleanRoom, String(password || "").trim());
    }

    const prevRoom = socket.data.room;
    if (prevRoom && prevRoom !== cleanRoom) {
      socket.leave(prevRoom);
      socket.to(prevRoom).emit("system-message", {
        room: prevRoom,
        text: `${socket.data.username} odadan ayrıldı.`
      });
    }

    socket.data.room = cleanRoom;
    socket.join(cleanRoom);
    socket.to(cleanRoom).emit("system-message", {
      room: cleanRoom,
      text: `${socket.data.username} odaya katıldı.`
    });

    const roomBg = state.settings.roomBackgrounds?.[cleanRoom] || null;
    socket.emit("room-background-update", {
      room: cleanRoom,
      background: roomBg
    });

    broadcastUsers();
    return true;
  }

  socket.on("join-chat", ({ sessionToken, room, password, vipColor }) => {
    const sess = sessions.get(sessionToken);
    if (!sess) {
      socket.emit("auth-required", { error: "Oturum bulunamadı, lütfen giriş yapın." });
      return;
    }

    let role = normalizeRoleName(sess.role);
    let muted = false;
    let resolvedVipColor = HEX_COLOR_RE.test(vipColor || "") ? vipColor : "#ff2a85";

    if (!sess.isGuest && sess.accountId) {
      const acc = accounts.get(sess.accountId);
      if (!acc || acc.banned) {
        socket.emit("auth-required", { error: "Hesap erişime kapalı." });
        return;
      }
      role = normalizeRoleName(acc.role);
      muted = Boolean(acc.muted);
      if (HEX_COLOR_RE.test(vipColor || "")) {
        acc.vipColor = vipColor;
        resolvedVipColor = vipColor;
        saveState();
      } else if (HEX_COLOR_RE.test(acc.vipColor || "")) {
        resolvedVipColor = acc.vipColor;
      }
    }

    socket.data.authenticated = true;
    socket.data.sessionToken = sessionToken;
    socket.data.accountId = sess.accountId || null;
    socket.data.isGuest = Boolean(sess.isGuest);
    socket.data.username = sess.username;
    socket.data.role = role;
    socket.data.muted = muted;
    socket.data.vipColor = resolvedVipColor;

    attemptRoomJoin(room || socket.data.room || "genel", password || "");

    socket.emit("welcome", {
      user: {
        accountId: socket.data.accountId,
        username: socket.data.username,
        role: socket.data.role,
        isGuest: socket.data.isGuest,
        muted: socket.data.muted,
        vipColor: socket.data.vipColor
      },
      users: getOnlineUsersList(),
      settings: getPublicSettings()
    });

    if (FULL_ADMIN_ROLES.has(socket.data.role)) {
      emitAdminStateToManagers();
    }
  });

  socket.on("join-room", ({ room, password }) => {
    if (!socket.data.authenticated) return;
    attemptRoomJoin(room, password);
  });

  socket.on("update-blocks", ({ blockedIds }) => {
    if (!socket.data.authenticated) return;
    socket.data.blockedIds = new Set(Array.isArray(blockedIds) ? blockedIds : []);
  });

  socket.on("update-vip-color", ({ color }) => {
    if (!socket.data.authenticated) return;
    if (!HEX_COLOR_RE.test(color || "")) return;
    socket.data.vipColor = color;
    if (!socket.data.isGuest && socket.data.accountId && accounts.has(socket.data.accountId)) {
      const acc = accounts.get(socket.data.accountId);
      acc.vipColor = color;
      saveState();
    }
    io.emit("vip-color-update", {
      accountId: socket.data.accountId,
      socketId: socket.id,
      color
    });
    broadcastUsers();
  });

  socket.on("mic-state", ({ active, remainingSeconds }) => {
    if (!socket.data.authenticated) return;
    if (socket.data.muted && active) {
      socket.data.micActive = false;
      broadcastUsers();
      return;
    }
    socket.data.micActive = Boolean(active);
    if (typeof remainingSeconds === "number" && !Number.isNaN(remainingSeconds)) {
      socket.data.remainingMicSeconds = Math.max(0, Math.min(300, Math.floor(remainingSeconds)));
    }
    broadcastUsers();
  });

  socket.on("hand-raise", ({ raised }) => {
    if (!socket.data.authenticated) return;
    socket.data.handRaised = Boolean(raised);
    broadcastUsers();
  });

  socket.on("room-message", ({ room, text, vipColor }) => {
    if (!socket.data.authenticated || socket.data.muted) return;
    const cleanText = String(text || "").trim().slice(0, 1000);
    if (!cleanText) return;

    const targetRoom = String(room || socket.data.room || "genel");
    const msgId = `msg_${crypto.randomUUID()}`;
    const activeVipColor = HEX_COLOR_RE.test(vipColor || "") ? vipColor : socket.data.vipColor;

    const payload = {
      id: msgId,
      room: targetRoom,
      fromId: socket.id,
      accountId: socket.data.accountId,
      fromName: socket.data.username,
      role: normalizeRoleName(socket.data.role),
      vipColor: activeVipColor,
      text: cleanText,
      time: nowTimeStr()
    };

    for (const [, s] of io.sockets.sockets) {
      if (s.data.authenticated && s.data.room === targetRoom && !s.data.blockedIds?.has(socket.id)) {
        s.emit("room-message", payload);
      }
    }
  });

  socket.on("message-reaction", ({ messageId, room, emoji }) => {
    if (!socket.data.authenticated) return;
    const cleanId = String(messageId || "").trim().slice(0, 80);
    const cleanEmoji = String(emoji || "").trim().slice(0, 16);
    if (!cleanId || !cleanEmoji) return;

    const targetRoom = String(room || socket.data.room || "genel");
    for (const [, s] of io.sockets.sockets) {
      if (s.data.authenticated && s.data.room === targetRoom && !s.data.blockedIds?.has(socket.id)) {
        s.emit("message-reaction", {
          messageId: cleanId,
          room: targetRoom,
          emoji: cleanEmoji,
          fromId: socket.id,
          fromName: socket.data.username
        });
      }
    }
  });

  socket.on("dm-message", ({ toId, text }) => {
    if (!socket.data.authenticated || socket.data.muted) return;
    const cleanText = String(text || "").trim().slice(0, 1000);
    const targetSocket = io.sockets.sockets.get(toId);
    if (!cleanText || !targetSocket || !targetSocket.data.authenticated) return;
    if (targetSocket.data.blockedIds?.has(socket.id)) return;

    const dmPayload = {
      fromId: socket.id,
      toId: targetSocket.id,
      fromName: socket.data.username,
      text: cleanText,
      time: nowTimeStr()
    };

    targetSocket.emit("dm-message", dmPayload);
    socket.emit("dm-message", dmPayload);
  });

  socket.on("room-invite", ({ toId, room, password }) => {
    if (!socket.data.authenticated) return;
    const targetSocket = io.sockets.sockets.get(toId);
    if (!targetSocket || !targetSocket.data.authenticated) return;
    if (targetSocket.data.blockedIds?.has(socket.id)) return;

    targetSocket.emit("room-invite", {
      fromId: socket.id,
      fromName: socket.data.username,
      room: String(room || socket.data.room || "genel"),
      password: String(password || "")
    });
  });

  socket.on("music-sync", (payload = {}) => {
    if (!socket.data.authenticated) return;
    if (!DJ_ROLES.has(normalizeRoleName(socket.data.role))) {
      socket.emit("room-error", { message: "Müzik yayını senkronu için DJ / Yayın, Moderatör veya Yönetici yetkisi gerekir." });
      return;
    }

    const targetRoom = String(payload.room || socket.data.room || "genel");
    io.to(targetRoom).emit("music-sync", {
      room: targetRoom,
      action: payload.action === "pause" ? "pause" : "play",
      url: String(payload.url || "").slice(0, 1000),
      time: Number(payload.time) || 0,
      by: socket.data.username
    });
  });

  socket.on("mod-room-action", ({ action, targetSocketId, room }) => {
    if (!socket.data.authenticated) return;
    const actorRole = normalizeRoleName(socket.data.role);
    if (!MOD_ROLES.has(actorRole)) return;

    const targetSocket = io.sockets.sockets.get(targetSocketId);
    if (!targetSocket || !targetSocket.data.authenticated) return;

    const targetRole = normalizeRoleName(targetSocket.data.role);
    if (FULL_ADMIN_ROLES.has(targetRole)) return;
    if (actorRole === "Moderatör" && targetRole === "Moderatör") return;

    const activeRoom = String(room || targetSocket.data.room || "genel");

    if (action === "toggle-room-mute") {
      const nextMuted = !Boolean(targetSocket.data.muted);
      targetSocket.data.muted = nextMuted;
      if (nextMuted) {
        targetSocket.data.micActive = false;
      }
      if (!targetSocket.data.isGuest && targetSocket.data.accountId && accounts.has(targetSocket.data.accountId)) {
        const acc = accounts.get(targetSocket.data.accountId);
        acc.muted = nextMuted;
        saveState();
      }
      targetSocket.emit("room-mute-state", { muted: nextMuted, room: activeRoom });
      io.to(activeRoom).emit("system-message", {
        room: activeRoom,
        text: `${targetSocket.data.username}, ${socket.data.username} tarafından ${nextMuted ? "susturuldu" : "sesi açıldı"}.`
      });
      broadcastUsers();
      emitAdminStateToManagers();
    }

    if (action === "kick-from-room") {
      targetSocket.leave(activeRoom);
      targetSocket.data.room = "genel";
      targetSocket.join("genel");
      targetSocket.emit("kicked", { reason: `#${activeRoom} odasından ${socket.data.username} tarafından çıkarıldınız.` });
      io.to(activeRoom).emit("system-message", {
        room: activeRoom,
        text: `${targetSocket.data.username}, ${socket.data.username} tarafından odadan çıkarıldı.`
      });
      broadcastUsers();
    }
  });

  socket.on("webrtc-offer", ({ toId, offer }) => {
    if (!socket.data.authenticated || !toId || !offer) return;
    const target = io.sockets.sockets.get(toId);
    if (target && !target.data.blockedIds?.has(socket.id)) {
      target.emit("webrtc-offer", { fromId: socket.id, offer });
    }
  });

  socket.on("webrtc-answer", ({ toId, answer }) => {
    if (!socket.data.authenticated || !toId || !answer) return;
    const target = io.sockets.sockets.get(toId);
    if (target && !target.data.blockedIds?.has(socket.id)) {
      target.emit("webrtc-answer", { fromId: socket.id, answer });
    }
  });

  socket.on("webrtc-ice", ({ toId, candidate }) => {
    if (!socket.data.authenticated || !toId || !candidate) return;
    const target = io.sockets.sockets.get(toId);
    if (target && !target.data.blockedIds?.has(socket.id)) {
      target.emit("webrtc-ice", { fromId: socket.id, candidate });
    }
  });

  socket.on("update-theme", (settings) => {
    if (!socket.data.authenticated || !FULL_ADMIN_ROLES.has(normalizeRoleName(socket.data.role))) return;
    if (settings && typeof settings === "object") {
      state.settings = {
        ...state.settings,
        preset: String(settings.preset || state.settings.preset || "custom"),
        accentColor: HEX_COLOR_RE.test(settings.accentColor || "") ? settings.accentColor : state.settings.accentColor,
        surfaceColor: HEX_COLOR_RE.test(settings.surfaceColor || "") ? settings.surfaceColor : state.settings.surfaceColor,
        panelColor: HEX_COLOR_RE.test(settings.panelColor || "") ? settings.panelColor : state.settings.panelColor
      };
      saveState();
      io.emit("theme-update", getPublicSettings());
      emitAdminStateToManagers();
    }
  });

  socket.on("admin-set-room-bg", ({ room, background }) => {
    if (!socket.data.authenticated || !FULL_ADMIN_ROLES.has(normalizeRoleName(socket.data.role))) return;
    const cleanRoom = String(room || "").trim().slice(0, 32);
    if (!cleanRoom) return;

    if (!state.settings.roomBackgrounds || typeof state.settings.roomBackgrounds !== "object") {
      state.settings.roomBackgrounds = {};
    }

    const sanitizedBg = sanitizeRoomBackground(background);
    if (sanitizedBg) {
      state.settings.roomBackgrounds[cleanRoom] = sanitizedBg;
    } else {
      delete state.settings.roomBackgrounds[cleanRoom];
    }

    saveState();
    io.emit("room-background-update", {
      room: cleanRoom,
      background: sanitizedBg
    });
    emitAdminStateToManagers();
  });

  socket.on("admin-set-role", ({ accountId, role }) => {
    const actorRole = normalizeRoleName(socket.data.role);
    if (!FULL_ADMIN_ROLES.has(actorRole)) return;

    const nextRole = normalizeRoleName(role);
    if (!VALID_ROLES.has(nextRole) || nextRole === "Kurucu") return;
    if (actorRole === "Yönetici" && nextRole === "Yönetici") return;

    const targetAccount = accounts.get(accountId);
    if (!targetAccount || normalizeRoleName(targetAccount.role) === "Kurucu") return;

    targetAccount.role = nextRole;
    saveState();

    for (const [, s] of io.sockets.sockets) {
      if (s.data.accountId === accountId) {
        s.data.role = nextRole;
        s.emit("role-updated", { accountId, role: nextRole });
      }
    }

    broadcastUsers();
    emitAdminStateToManagers();
  });

  socket.on("admin-action", ({ action, accountId }) => {
    const actorRole = normalizeRoleName(socket.data.role);
    if (!FULL_ADMIN_ROLES.has(actorRole)) return;

    if (action === "toggle-room-lock") {
      state.settings.roomLocked = !Boolean(state.settings.roomLocked);
      saveState();
      io.emit("theme-update", getPublicSettings());
      emitAdminStateToManagers();
      return;
    }

    const acc = accounts.get(accountId);
    if (!acc || normalizeRoleName(acc.role) === "Kurucu") return;

    if (action === "toggle-mute") {
      acc.muted = !Boolean(acc.muted);
      saveState();
      for (const [, s] of io.sockets.sockets) {
        if (s.data.accountId === accountId) {
          s.data.muted = acc.muted;
          if (acc.muted) s.data.micActive = false;
          s.emit("room-mute-state", { muted: acc.muted, room: s.data.room || "genel" });
        }
      }
    } else if (action === "toggle-ban") {
      acc.banned = !Boolean(acc.banned);
      saveState();
      if (acc.banned) {
        for (const [, s] of io.sockets.sockets) {
          if (s.data.accountId === accountId) {
            s.emit("auth-required", { error: "Hesabınız yönetim tarafından engellendi." });
            s.disconnect(true);
          }
        }
      }
    }

    broadcastUsers();
    emitAdminStateToManagers();
  });

  socket.on("disconnect", () => {
    if (socket.data?.authenticated && socket.data?.room) {
      socket.to(socket.data.room).emit("system-message", {
        room: socket.data.room,
        text: `${socket.data.username} bağlantısı koptu.`
      });
    }
    broadcastUsers();
  });
});

server.listen(PORT, () => {
  console.log(`SpeakyChat sunucusu http://localhost:${PORT} adresinde çalışıyor`);
});
