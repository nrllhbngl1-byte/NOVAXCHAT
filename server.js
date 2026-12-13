const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
app.set("trust proxy", true);

app.use(express.json({ limit: "128kb" }));
app.use(express.urlencoded({ extended: true }));

const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const ROOT_DIR = __dirname;
const PUBLIC_DIR = path.join(ROOT_DIR, "public");
const DB_FILE = path.join(ROOT_DIR, "users-db.json");
const FOUNDER_FILE = path.join(ROOT_DIR, "founder.json");
const SETTINGS_FILE = path.join(ROOT_DIR, "settings.json");

if (!fs.existsSync(PUBLIC_DIR)) {
  fs.mkdirSync(PUBLIC_DIR, { recursive: true });
}

function resolveIndexHtml() {
  const publicIndex = path.join(PUBLIC_DIR, "index.html");
  const rootIndex = path.join(ROOT_DIR, "index.html");
  if (fs.existsSync(publicIndex)) return publicIndex;
  if (fs.existsSync(rootIndex)) return rootIndex;
  return publicIndex;
}

app.use(express.static(PUBLIC_DIR));

app.get("/", (_req, res) => {
  const targetHtml = resolveIndexHtml();
  if (fs.existsSync(targetHtml)) {
    return res.sendFile(targetHtml);
  }
  return res.status(404).send("index.html bulunamadi. Lutfen public/index.html dosyasini olusturun.");
});

function readJson(filePath, fallback) {
  try {
    if (fs.existsSync(filePath)) {
      const raw = fs.readFileSync(filePath, "utf8").trim();
      if (raw) return JSON.parse(raw);
    }
  } catch (err) {
    console.error(`[JSON OKUMA HATASI] ${path.basename(filePath)}:`, err.message);
  }
  return fallback;
}

function writeJson(filePath, data) {
  try {
    fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
  } catch (err) {
    console.error(`[JSON YAZMA HATASI] ${path.basename(filePath)}:`, err.message);
  }
}

const DEFAULT_SETTINGS = {
  preset: "midnight",
  accentColor: "#6366f1",
  surfaceColor: "#070b14",
  panelColor: "#0e1525",
  roomLocked: false
};

let dbState = readJson(DB_FILE, { users: [] });
if (!Array.isArray(dbState.users)) dbState.users = [];

let founderRecord = readJson(FOUNDER_FILE, null);
let siteSettings = {
  ...DEFAULT_SETTINGS,
  ...readJson(SETTINGS_FILE, {})
};

const guestSessions = new Map();
const roomPasswords = new Map();

function saveDb() {
  writeJson(DB_FILE, dbState);
}

function saveSettings() {
  writeJson(SETTINGS_FILE, siteSettings);
}

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const hash = crypto.scryptSync(String(password), salt, 64).toString("hex");
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, originalHex] = storedHash.split(":");
  const derivedBuf = crypto.scryptSync(String(password), salt, 64);
  const originalBuf = Buffer.from(originalHex, "hex");
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

function findAccountByUsername(username) {
  const target = String(username || "").trim().toLowerCase();
  if (!target) return null;
  return dbState.users.find((u) => String(u.username || "").toLowerCase() === target) || null;
}

function findAccountByToken(token) {
  const cleanToken = String(token || "").trim();
  if (!cleanToken) return null;
  if (guestSessions.has(cleanToken)) {
    return guestSessions.get(cleanToken);
  }
  return dbState.users.find((u) => u.sessionToken === cleanToken) || null;
}

function isFounderUsername(username) {
  if (!founderRecord || !founderRecord.username) return false;
  return String(username || "").trim().toLowerCase() === String(founderRecord.username).trim().toLowerCase();
}

function resolveAccountRole(account) {
  if (!account || account.isGuest) return "Misafir Üye";
  if (isFounderUsername(account.username)) return "Kurucu";
  if (account.role === "Yönetici") return "Yönetici";
  return "Misafir Üye";
}

function hasAdminAccess(role) {
  return role === "Kurucu" || role === "Yönetici";
}

app.get("/health", (_req, res) => {
  res.status(200).json({
    ok: true,
    users: dbState.users.length,
    guests: guestSessions.size,
    hasIndexHtml: fs.existsSync(resolveIndexHtml())
  });
});

app.get("/api/settings", (_req, res) => {
  res.status(200).json({ ok: true, settings: siteSettings });
});

app.post("/api/auth/register", (req, res) => {
  const username = String(req.body?.username || "").trim().slice(0, 24);
  const password = String(req.body?.password || "");

  if (username.length < 2) {
    return res.status(400).json({ ok: false, error: "Kullanıcı adı en az 2 karakter olmalı." });
  }
  if (password.length < 4) {
    return res.status(400).json({ ok: false, error: "Şifre en az 4 karakter olmalı." });
  }
  if (findAccountByUsername(username)) {
    return res.status(409).json({ ok: false, error: "Bu kullanıcı adı zaten kayıtlı." });
  }

  const isFirstEver = dbState.users.length === 0 && !founderRecord;
  const sessionToken = crypto.randomBytes(24).toString("hex");
  const initialRole = isFirstEver ? "Kurucu" : "Misafir Üye";

  const newAccount = {
    id: crypto.randomUUID(),
    username,
    passwordHash: hashPassword(password),
    role: initialRole,
    banned: false,
    muted: false,
    sessionToken,
    createdAt: new Date().toISOString()
  };

  dbState.users.push(newAccount);
  saveDb();

  if (isFirstEver) {
    founderRecord = { username, token: sessionToken };
    writeJson(FOUNDER_FILE, founderRecord);
  }

  return res.status(201).json({
    ok: true,
    user: {
      id: newAccount.id,
      username: newAccount.username,
      role: resolveAccountRole(newAccount),
      muted: false,
      isGuest: false,
      sessionToken: newAccount.sessionToken
    },
    settings: siteSettings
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
    return res.status(403).json({ ok: false, error: "Hesabınız yönetici tarafından engellenmiş." });
  }

  account.sessionToken = crypto.randomBytes(24).toString("hex");
  account.role = resolveAccountRole(account);
  saveDb();

  return res.status(200).json({
    ok: true,
    user: {
      id: account.id,
      username: account.username,
      role: account.role,
      muted: Boolean(account.muted),
      isGuest: false,
      sessionToken: account.sessionToken
    },
    settings: siteSettings
  });
});

app.post("/api/auth/guest", (req, res) => {
  const rawName = String(req.body?.username || "").trim().slice(0, 24);
  const randomSuffix = crypto.randomInt(100, 999);
  const username = rawName.length >= 2 ? rawName : `Misafir_${randomSuffix}`;

  if (findAccountByUsername(username)) {
    return res.status(409).json({
      ok: false,
      error: "Bu isim kayıtlı bir üyeye ait. Farklı bir misafir adı yazın."
    });
  }

  const guestToken = `guest_${crypto.randomBytes(18).toString("hex")}`;
  const guestAccount = {
    id: `guest-${crypto.randomUUID()}`,
    username,
    role: "Misafir Üye",
    muted: false,
    banned: false,
    isGuest: true,
    sessionToken: guestToken
  };

  guestSessions.set(guestToken, guestAccount);

  return res.status(200).json({
    ok: true,
    user: {
      id: guestAccount.id,
      username: guestAccount.username,
      role: "Misafir Üye",
      muted: false,
      isGuest: true,
      sessionToken: guestToken
    },
    settings: siteSettings
  });
});

app.use("/api", (_req, res) => {
  res.status(404).json({ ok: false, error: "API uç noktası bulunamadı." });
});

const onlineSockets = new Map();

function getOnlineUsersList() {
  return Array.from(onlineSockets.values()).map((entry) => ({
    id: entry.socketId,
    accountId: entry.accountId,
    username: entry.username,
    role: entry.role,
    room: entry.room,
    muted: Boolean(entry.muted),
    isGuest: Boolean(entry.isGuest),
    handRaised: Boolean(entry.handRaised),
    micActive: Boolean(entry.micActive),
    remainingMicSeconds: typeof entry.remainingMicSeconds === "number" ? entry.remainingMicSeconds : 300,
    blockedIds: Array.isArray(entry.blockedIds) ? entry.blockedIds : []
  }));
}

function getAllAccountsSummary() {
  return dbState.users.map((u) => ({
    id: u.id,
    username: u.username,
    role: resolveAccountRole(u),
    muted: Boolean(u.muted),
    banned: Boolean(u.banned),
    createdAt: u.createdAt
  }));
}

function emitAdminPanelState(targetSocketId = null) {
  const payload = {
    accounts: getAllAccountsSummary(),
    settings: siteSettings
  };

  if (targetSocketId) {
    io.to(targetSocketId).emit("admin-state", payload);
    return;
  }

  for (const entry of onlineSockets.values()) {
    if (hasAdminAccess(entry.role)) {
      io.to(entry.socketId).emit("admin-state", payload);
    }
  }
}

function validateAndEnterRoom(socket, entry, requestedRoom, password = "") {
  const cleanRoom = String(requestedRoom || "genel").trim().slice(0, 32) || "genel";
  const cleanPass = String(password || "").trim();

  if (siteSettings.roomLocked && !hasAdminAccess(entry.role)) {
    socket.emit("room-error", { message: "Odalar şu anda yönetim tarafından kilitlendi." });
    return false;
  }

  if (roomPasswords.has(cleanRoom)) {
    const savedPass = roomPasswords.get(cleanRoom);
    if (savedPass && savedPass !== cleanPass && !hasAdminAccess(entry.role)) {
      socket.emit("room-error", { message: `#${cleanRoom} odası şifreli. Doğru şifreyi girin.` });
      return false;
    }
  } else if (cleanPass && !["genel", "sohbet", "oyun", "muzik"].includes(cleanRoom)) {
    roomPasswords.set(cleanRoom, cleanPass);
  }

  if (entry.room && entry.room !== cleanRoom) {
    socket.leave(entry.room);
    socket.to(entry.room).emit("system-message", {
      room: entry.room,
      text: `${entry.username} odadan ayrıldı.`
    });
  }

  entry.room = cleanRoom;
  socket.join(cleanRoom);
  return true;
}

io.on("connection", (socket) => {
  socket.emit("theme-update", siteSettings);

  socket.on("join-chat", (payload = {}) => {
    const token = String(payload.sessionToken || "");
    const account = findAccountByToken(token);

    if (!account) {
      socket.emit("auth-required", { error: "Oturum süresi doldu veya geçersiz. Lütfen tekrar giriş yapın." });
      return;
    }

    if (account.banned) {
      socket.emit("auth-required", { error: "Hesabınız yönetici tarafından engellenmiş." });
      return;
    }

    const isGuest = Boolean(account.isGuest);
    const effectiveRole = isGuest ? "Misafir Üye" : resolveAccountRole(account);

    if (!isGuest) {
      account.role = effectiveRole;
      saveDb();
    }

    const previous = onlineSockets.get(socket.id);
    const entry = {
      socketId: socket.id,
      accountId: account.id,
      username: account.username,
      role: effectiveRole,
      room: previous?.room || "",
      muted: Boolean(account.muted),
      isGuest,
      handRaised: Boolean(previous?.handRaised),
      micActive: Boolean(previous?.micActive),
      remainingMicSeconds: typeof previous?.remainingMicSeconds === "number" ? previous.remainingMicSeconds : 300,
      blockedIds: previous && Array.isArray(previous.blockedIds) ? previous.blockedIds : []
    };

    const targetRoom = String(payload.room || "genel").trim().slice(0, 32) || "genel";
    const entered = validateAndEnterRoom(socket, entry, targetRoom, payload.password || "");
    if (!entered) {
      entry.room = "genel";
      socket.join("genel");
    }

    onlineSockets.set(socket.id, entry);

    socket.emit("welcome", {
      user: {
        id: socket.id,
        accountId: account.id,
        username: account.username,
        role: effectiveRole,
        muted: Boolean(account.muted),
        isGuest,
        sessionToken: token
      },
      users: getOnlineUsersList(),
      settings: siteSettings
    });

    io.emit("users-update", getOnlineUsersList());
    socket.to(entry.room).emit("system-message", {
      room: entry.room,
      text: `${account.username} odaya katıldı.`
    });

    if (hasAdminAccess(effectiveRole)) {
      emitAdminPanelState(socket.id);
    }
  });

  socket.on("join-room", (payload = {}) => {
    const current = onlineSockets.get(socket.id);
    if (!current) return;

    const ok = validateAndEnterRoom(socket, current, payload.room, payload.password || "");
    if (!ok) return;

    onlineSockets.set(socket.id, current);
    io.emit("users-update", getOnlineUsersList());
    socket.to(current.room).emit("system-message", {
      room: current.room,
      text: `${current.username} odaya katıldı.`
    });
  });

  socket.on("hand-raise", (payload = {}) => {
    const current = onlineSockets.get(socket.id);
    if (!current) return;
    current.handRaised = Boolean(payload.raised);
    onlineSockets.set(socket.id, current);
    io.emit("users-update", getOnlineUsersList());
  });

  socket.on("mic-state", (payload = {}) => {
    const current = onlineSockets.get(socket.id);
    if (!current) return;
    current.micActive = Boolean(payload.active);
    if (typeof payload.remainingSeconds === "number") {
      current.remainingMicSeconds = Math.max(0, Math.min(300, Math.floor(payload.remainingSeconds)));
    }
    onlineSockets.set(socket.id, current);
    io.emit("users-update", getOnlineUsersList());
  });

  socket.on("room-message", (payload = {}) => {
    const sender = onlineSockets.get(socket.id);
    if (!sender || sender.muted) return;

    const text = String(payload.text || "").trim().slice(0, 1000);
    if (!text) return;

    const targetRoom = String(payload.room || sender.room || "genel").trim().slice(0, 32) || "genel";
    io.to(targetRoom).emit("room-message", {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      fromId: sender.socketId,
      fromName: sender.username,
      role: sender.role,
      room: targetRoom,
      text,
      time: new Date().toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" })
    });
  });

  socket.on("dm-message", (payload = {}) => {
    const sender = onlineSockets.get(socket.id);
    const receiver = onlineSockets.get(String(payload.toId || ""));
    const text = String(payload.text || "").trim().slice(0, 1000);
    if (!sender || !receiver || !text || sender.muted) return;

    if (Array.isArray(receiver.blockedIds) && receiver.blockedIds.includes(sender.socketId)) {
      return;
    }

    const dmPayload = {
      id: `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      fromId: sender.socketId,
      fromName: sender.username,
      toId: receiver.socketId,
      toName: receiver.username,
      text,
      time: new Date().toLocaleTimeString("tr-TR", { hour: "2-digit", minute: "2-digit" })
    };

    socket.emit("dm-message", dmPayload);
    if (receiver.socketId !== sender.socketId) {
      io.to(receiver.socketId).emit("dm-message", dmPayload);
    }
  });

  socket.on("room-invite", (payload = {}) => {
    const sender = onlineSockets.get(socket.id);
    const target = onlineSockets.get(String(payload.toId || ""));
    if (!sender || !target) return;

    if (Array.isArray(target.blockedIds) && target.blockedIds.includes(sender.socketId)) {
      return;
    }

    io.to(target.socketId).emit("room-invite", {
      fromId: sender.socketId,
      fromName: sender.username,
      room: String(payload.room || sender.room || "genel"),
      password: String(payload.password || "")
    });
  });

  socket.on("music-sync", (payload = {}) => {
    const sender = onlineSockets.get(socket.id);
    if (!sender) return;
    const targetRoom = String(payload.room || sender.room || "genel");
    io.to(targetRoom).emit("music-sync", {
      room: targetRoom,
      action: payload.action === "pause" ? "pause" : "play",
      url: String(payload.url || "").slice(0, 500),
      time: Number(payload.time) || 0,
      by: sender.username
    });
  });

  socket.on("webrtc-offer", (payload = {}) => {
    const targetId = String(payload.toId || "");
    if (!targetId || !payload.offer) return;
    io.to(targetId).emit("webrtc-offer", {
      fromId: socket.id,
      offer: payload.offer
    });
  });

  socket.on("webrtc-answer", (payload = {}) => {
    const targetId = String(payload.toId || "");
    if (!targetId || !payload.answer) return;
    io.to(targetId).emit("webrtc-answer", {
      fromId: socket.id,
      answer: payload.answer
    });
  });

  socket.on("webrtc-ice", (payload = {}) => {
    const targetId = String(payload.toId || "");
    if (!targetId || !payload.candidate) return;
    io.to(targetId).emit("webrtc-ice", {
      fromId: socket.id,
      candidate: payload.candidate
    });
  });

  socket.on("update-blocks", (payload = {}) => {
    const user = onlineSockets.get(socket.id);
    if (!user) return;
    user.blockedIds = Array.isArray(payload.blockedIds) ? payload.blockedIds.map(String) : [];
    onlineSockets.set(socket.id, user);
    io.emit("users-update", getOnlineUsersList());
  });

  socket.on("kick-user", (payload = {}) => {
    const actor = onlineSockets.get(socket.id);
    const target = onlineSockets.get(String(payload.targetSocketId || ""));
    if (!actor || !hasAdminAccess(actor.role) || !target || target.role === "Kurucu") return;

    io.to(target.socketId).emit("kicked", {
      reason: `${actor.username} (${actor.role}) tarafından odadan çıkarıldınız.`
    });
  });

  socket.on("update-theme", (payload = {}) => {
    const actor = onlineSockets.get(socket.id);
    if (!actor || !hasAdminAccess(actor.role)) return;

    const hexRegex = /^#[0-9a-fA-F]{6}$/;
    siteSettings = {
      ...siteSettings,
      preset: String(payload.preset || siteSettings.preset || "midnight").slice(0, 30),
      accentColor: hexRegex.test(payload.accentColor || "") ? payload.accentColor : siteSettings.accentColor,
      surfaceColor: hexRegex.test(payload.surfaceColor || "") ? payload.surfaceColor : siteSettings.surfaceColor,
      panelColor: hexRegex.test(payload.panelColor || "") ? payload.panelColor : siteSettings.panelColor
    };
    saveSettings();

    io.emit("theme-update", siteSettings);
    emitAdminPanelState();
  });

  socket.on("admin-set-role", (payload = {}) => {
    const actor = onlineSockets.get(socket.id);
    if (!actor || actor.role !== "Kurucu") return;

    const targetAccount = dbState.users.find((u) => u.id === payload.accountId);
    if (!targetAccount || isFounderUsername(targetAccount.username)) return;

    const nextRole = payload.role === "Yönetici" ? "Yönetici" : "Misafir Üye";
    targetAccount.role = nextRole;
    saveDb();

    for (const entry of onlineSockets.values()) {
      if (entry.accountId === targetAccount.id) {
        entry.role = nextRole;
        io.to(entry.socketId).emit("role-updated", { role: nextRole });
      }
    }

    io.emit("users-update", getOnlineUsersList());
    emitAdminPanelState();
  });

  socket.on("admin-action", (payload = {}) => {
    const actor = onlineSockets.get(socket.id);
    if (!actor || !hasAdminAccess(actor.role)) return;

    const action = String(payload.action || "");

    if (action === "toggle-room-lock") {
      siteSettings.roomLocked = !siteSettings.roomLocked;
      saveSettings();
      io.emit("theme-update", siteSettings);
      io.emit("system-message", {
        room: actor.room,
        text: siteSettings.roomLocked
          ? "Odalar yönetim panelinden kilitlendi."
          : "Oda kilidi kaldırıldı."
      });
      emitAdminPanelState();
      return;
    }

    const targetAccount = dbState.users.find((u) => u.id === payload.accountId);
    if (!targetAccount || isFounderUsername(targetAccount.username)) return;

    if (action === "toggle-mute") {
      targetAccount.muted = !targetAccount.muted;
      saveDb();
      for (const entry of onlineSockets.values()) {
        if (entry.accountId === targetAccount.id) {
          entry.muted = targetAccount.muted;
          io.to(entry.socketId).emit("system-message", {
            room: entry.room,
            text: targetAccount.muted ? "Yönetici tarafından susturuldunuz." : "Susturma kaldırıldı."
          });
        }
      }
    } else if (action === "toggle-ban") {
      targetAccount.banned = !targetAccount.banned;
      saveDb();
      if (targetAccount.banned) {
        for (const entry of onlineSockets.values()) {
          if (entry.accountId === targetAccount.id) {
            io.to(entry.socketId).emit("auth-required", { error: "Hesabınız yönetici tarafından engellendi." });
            io.sockets.sockets.get(entry.socketId)?.disconnect(true);
          }
        }
      }
    }

    io.emit("users-update", getOnlineUsersList());
    emitAdminPanelState();
  });

  socket.on("disconnect", () => {
    const leaving = onlineSockets.get(socket.id);
    onlineSockets.delete(socket.id);
    io.emit("users-update", getOnlineUsersList());
    if (leaving) {
      socket.to(leaving.room).emit("system-message", {
        room: leaving.room,
        text: `${leaving.username} ayrıldı.`
      });
    }
  });
});

const PORT = Number(process.env.PORT) || 3000;
server.listen(PORT, "0.0.0.0", () => {
  console.log(`SpeakyChat sunucusu aktif: http://localhost:${PORT}`);
});
