const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const express = require("express");
const http = require("http");
const { Server } = require("socket.io");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: {
    origin: "*",
    methods: ["GET", "POST"]
  }
});

const PORT = process.env.PORT || 3000;
const DATA_DIR = path.join(__dirname, "data");
const STATE_FILE = path.join(DATA_DIR, "state.json");
const HEX_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
const MIC_LIMIT_SECONDS = 300;
const FLASH_DISALLOWED_ROLES = new Set(["Misafir Üye", "Kayıtlı Üye"]);

const ROLE_HIERARCHY = [
  "Kurucu",
  "Yönetici",
  "Moderatör",
  "DJ / Yayın",
  "VIP Üye",
  "Kayıtlı Üye",
  "Misafir Üye"
];

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

let accounts = new Map();
let sessions = new Map();
let roomPasswords = new Map();
let roomMutedAccounts = new Set();
let roomMutedSockets = new Set();

let settings = {
  preset: "midnight",
  accentColor: "#6366f1",
  surfaceColor: "#070b14",
  panelColor: "#0e1525",
  roomLocked: false,
  roomBackgrounds: {}
};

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

function canUseAnimatedFlashNick(role, isGuest = false) {
  if (isGuest) return false;
  const cleanRole = normalizeRoleName(role);
  return !FLASH_DISALLOWED_ROLES.has(cleanRole);
}

function sanitizeImageUrl(urlVal) {
  const trimmed = String(urlVal || "").trim();
  if (!trimmed) return "";
  if (
    /^https?:\/\//i.test(trimmed) ||
    /^data:image\/(png|jpeg|jpg|webp|gif);base64,/i.test(trimmed)
  ) {
    return trimmed.slice(0, 2000);
  }
  return "";
}

function sanitizeFlashNick(flash, role, isGuest = false) {
  if (!canUseAnimatedFlashNick(role, isGuest)) {
    return { enabled: false, imageUrl: "" };
  }
  if (!flash || typeof flash !== "object") {
    return { enabled: false, imageUrl: "" };
  }
  const imageUrl = sanitizeImageUrl(flash.imageUrl || "");
  const enabled = Boolean(flash.enabled) && Boolean(imageUrl);
  return { enabled, imageUrl };
}

function sanitizeRoomBackground(bg) {
  if (!bg || typeof bg !== "object") return null;
  const allowedPresets = new Set(["default", "aurora", "sunset", "cybergrid", "custom"]);
  const preset = allowedPresets.has(bg.preset) ? bg.preset : "custom";
  const color = HEX_COLOR_RE.test(bg.color || "") ? bg.color : "";
  const gradient = String(bg.gradient || "").trim().slice(0, 500);
  const imageUrl = sanitizeImageUrl(bg.imageUrl || "");

  if (!color && !gradient && !imageUrl) return null;
  return { preset, color, gradient, imageUrl };
}

function canFullAdmin(role) {
  const r = normalizeRoleName(role);
  return r === "Kurucu" || r === "Yönetici";
}

function canModerateRoom(role) {
  const r = normalizeRoleName(role);
  return r === "Kurucu" || r === "Yönetici" || r === "Moderatör";
}

function canBroadcastMusicDj(role) {
  const r = normalizeRoleName(role);
  return r === "Kurucu" || r === "Yönetici" || r === "Moderatör" || r === "DJ / Yayın";
}

function saveState() {
  const payload = {
    accounts: Array.from(accounts.values()),
    sessions: Array.from(sessions.entries()),
    roomPasswords: Array.from(roomPasswords.entries()),
    settings
  };
  fs.writeFileSync(STATE_FILE, JSON.stringify(payload, null, 2), "utf8");
}

function loadState() {
  if (!fs.existsSync(STATE_FILE)) return;
  try {
    const raw = JSON.parse(fs.readFileSync(STATE_FILE, "utf8"));
    if (Array.isArray(raw.accounts)) {
      accounts = new Map(
        raw.accounts.map((acc) => {
          const cleanRole = normalizeRoleName(acc.role);
          return [
            acc.id,
            {
              ...acc,
              role: cleanRole,
              vipColor: HEX_COLOR_RE.test(acc.vipColor || "") ? acc.vipColor : "#ff2a85",
              flashNick: sanitizeFlashNick(acc.flashNick, cleanRole, false)
            }
          ];
        })
      );
    }
    if (Array.isArray(raw.sessions)) {
      sessions = new Map(raw.sessions);
    }
    if (Array.isArray(raw.roomPasswords)) {
      roomPasswords = new Map(raw.roomPasswords);
    }
    if (raw.settings && typeof raw.settings === "object") {
      settings = {
        ...settings,
        ...raw.settings,
        roomBackgrounds:
          raw.settings.roomBackgrounds && typeof raw.settings.roomBackgrounds === "object"
            ? raw.settings.roomBackgrounds
            : {}
      };
    }
  } catch (err) {
    console.error("Durum dosyası okunamadı:", err);
  }
}

loadState();

function hashPassword(password, salt = crypto.randomBytes(16).toString("hex")) {
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || !storedHash.includes(":")) return false;
  const [salt, originalHex] = storedHash.split(":");
  const derivedBuf = crypto.scryptSync(password, salt, 64);
  const originalBuf = Buffer.from(originalHex, "hex");
  if (derivedBuf.length !== originalBuf.length) return false;
  return crypto.timingSafeEqual(derivedBuf, originalBuf);
}

function createSessionToken(payload) {
  const token = crypto.randomBytes(24).toString("hex");
  sessions.set(token, {
    ...payload,
    createdAt: Date.now()
  });
  saveState();
  return token;
}

function getTimeLabel() {
  return new Date().toLocaleTimeString("tr-TR", {
    hour: "2-digit",
    minute: "2-digit"
  });
}

function isSocketMutedInRoom(socketObj, roomName) {
  if (!socketObj?.data) return false;
  if (socketObj.data.muted) return true;
  const r = String(roomName || socketObj.data.room || "genel");
  if (socketObj.data.accountId && roomMutedAccounts.has(`${r}::${socketObj.data.accountId}`)) {
    return true;
  }
  if (roomMutedSockets.has(`${r}::${socketObj.id}`)) {
    return true;
  }
  return false;
}

function getOnlineUsersList() {
  const list = [];
  for (const [, s] of io.sockets.sockets) {
    if (!s.data.authenticated) continue;
    const role = normalizeRoleName(s.data.role);
    const isGuest = Boolean(s.data.isGuest);
    list.push({
      id: s.id,
      accountId: s.data.accountId || null,
      username: s.data.username,
      role,
      isGuest,
      room: s.data.room || "genel",
      muted: isSocketMutedInRoom(s, s.data.room || "genel"),
      vipColor: HEX_COLOR_RE.test(s.data.vipColor || "") ? s.data.vipColor : "#ff2a85",
      flashNick: sanitizeFlashNick(s.data.flashNick, role, isGuest),
      handRaised: Boolean(s.data.handRaised),
      micActive: Boolean(s.data.micActive),
      remainingMicSeconds:
        typeof s.data.remainingMicSeconds === "number"
          ? Math.max(0, Math.min(MIC_LIMIT_SECONDS, s.data.remainingMicSeconds))
          : MIC_LIMIT_SECONDS
    });
  }
  return list;
}

function broadcastUsers() {
  io.emit("users-update", getOnlineUsersList());
}

function emitAdminStateToFullAdmins() {
  const accountsPayload = Array.from(accounts.values()).map((a) => {
    const cleanRole = normalizeRoleName(a.role);
    return {
      id: a.id,
      username: a.username,
      role: cleanRole,
      muted: Boolean(a.muted),
      banned: Boolean(a.banned),
      vipColor: HEX_COLOR_RE.test(a.vipColor || "") ? a.vipColor : "#ff2a85",
      flashNick: sanitizeFlashNick(a.flashNick, cleanRole, false)
    };
  });

  for (const [, s] of io.sockets.sockets) {
    if (s.data.authenticated && canFullAdmin(s.data.role)) {
      s.emit("admin-state", {
        accounts: accountsPayload,
        settings
      });
    }
  }
}

app.get("/api/settings", (_req, res) => {
  res.json({ ok: true, settings });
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

  const exists = Array.from(accounts.values()).some(
    (a) => a.username.toLowerCase() === username.toLowerCase()
  );
  if (exists) {
    return res.status(409).json({ ok: false, error: "Bu kullanıcı adı zaten kayıtlı." });
  }

  const isFirstAccount = accounts.size === 0;
  const id = crypto.randomUUID();
  const account = {
    id,
    username,
    passwordHash: hashPassword(password),
    role: isFirstAccount ? "Kurucu" : "Kayıtlı Üye",
    muted: false,
    banned: false,
    vipColor: "#ff2a85",
    flashNick: { enabled: false, imageUrl: "" },
    createdAt: Date.now()
  };

  accounts.set(id, account);
  const sessionToken = createSessionToken({
    accountId: id,
    username: account.username,
    isGuest: false
  });

  emitAdminStateToFullAdmins();

  return res.json({
    ok: true,
    user: {
      accountId: account.id,
      username: account.username,
      role: account.role,
      muted: account.muted,
      vipColor: account.vipColor,
      flashNick: account.flashNick,
      isGuest: false,
      sessionToken
    },
    settings
  });
});

app.post("/api/auth/login", (req, res) => {
  const username = String(req.body?.username || "").trim();
  const password = String(req.body?.password || "");

  const account = Array.from(accounts.values()).find(
    (a) => a.username.toLowerCase() === username.toLowerCase()
  );

  if (!account || !verifyPassword(password, account.passwordHash)) {
    return res.status(401).json({ ok: false, error: "Kullanıcı adı veya şifre hatalı." });
  }

  if (account.banned) {
    return res.status(403).json({ ok: false, error: "Hesabınız yönetim tarafından engellenmiştir." });
  }

  account.role = normalizeRoleName(account.role);
  account.flashNick = sanitizeFlashNick(account.flashNick, account.role, false);

  const sessionToken = createSessionToken({
    accountId: account.id,
    username: account.username,
    isGuest: false
  });

  return res.json({
    ok: true,
    user: {
      accountId: account.id,
      username: account.username,
      role: account.role,
      muted: Boolean(account.muted),
      vipColor: HEX_COLOR_RE.test(account.vipColor || "") ? account.vipColor : "#ff2a85",
      flashNick: account.flashNick,
      isGuest: false,
      sessionToken
    },
    settings
  });
});

app.post("/api/auth/guest", (req, res) => {
  const rawName = String(req.body?.username || "").trim();
  const baseName = rawName.replace(/[^a-zA-Z0-9_çğıöşüÇĞİÖŞÜ -]/g, "").slice(0, 18);
  const guestName = baseName
    ? `Misafir_${baseName}`
    : `Misafir_${crypto.randomInt(1000, 9999)}`;

  const guestId = `guest_${crypto.randomUUID()}`;
  const sessionToken = createSessionToken({
    accountId: guestId,
    username: guestName,
    role: "Misafir Üye",
    isGuest: true
  });

  return res.json({
    ok: true,
    user: {
      accountId: guestId,
      username: guestName,
      role: "Misafir Üye",
      muted: false,
      vipColor: "#ff2a85",
      flashNick: { enabled: false, imageUrl: "" },
      isGuest: true,
      sessionToken
    },
    settings
  });
});

function attemptJoinRoom(socket, requestedRoom, password = "") {
  const room = String(requestedRoom || "genel").trim().slice(0, 32) || "genel";
  const pass = String(password || "");

  if (settings.roomLocked && !canFullAdmin(socket.data.role)) {
    socket.emit("room-error", { message: "Odalar şu an Kurucu/Yönetici tarafından kilitlendi." });
    return false;
  }

  if (roomPasswords.has(room)) {
    const expectedPass = roomPasswords.get(room);
    if (expectedPass && expectedPass !== pass && !canFullAdmin(socket.data.role)) {
      socket.emit("room-error", { message: `#${room} odası şifreli veya şifre hatalı.` });
      return false;
    }
  } else if (pass) {
    roomPasswords.set(room, pass);
    saveState();
  }

  const prevRoom = socket.data.room;
  if (prevRoom && prevRoom !== room) {
    socket.leave(prevRoom);
    io.to(prevRoom).emit("typing-update", {
      room: prevRoom,
      socketId: socket.id,
      username: socket.data.username,
      isTyping: false
    });
    io.to(prevRoom).emit("system-message", {
      room: prevRoom,
      text: `${socket.data.username} #${room} odasına geçti.`
    });
  }

  socket.join(room);
  socket.data.room = room;

  io.to(room).emit("system-message", {
    room,
    text: `${socket.data.username} #${room} odasına katıldı.`
  });

  socket.emit("room-mute-state", {
    muted: isSocketMutedInRoom(socket, room),
    room
  });

  if (settings.roomBackgrounds && Object.prototype.hasOwnProperty.call(settings.roomBackgrounds, room)) {
    socket.emit("room-background-update", {
      room,
      background: settings.roomBackgrounds[room]
    });
  }

  broadcastUsers();
  return true;
}

io.on("connection", (socket) => {
  socket.data.authenticated = false;
  socket.data.blockedIds = new Set();
  socket.data.handRaised = false;
  socket.data.micActive = false;
  socket.data.remainingMicSeconds = MIC_LIMIT_SECONDS;
  socket.data.flashNick = { enabled: false, imageUrl: "" };

  socket.on("join-chat", (payload = {}) => {
    const token = String(payload.sessionToken || "");
    const session = sessions.get(token);

    if (!session) {
      socket.emit("auth-required", { error: "Oturum bulunamadı. Lütfen giriş yapın." });
      return;
    }

    if (session.isGuest) {
      socket.data.authenticated = true;
      socket.data.accountId = session.accountId;
      socket.data.username = session.username;
      socket.data.role = "Misafir Üye";
      socket.data.muted = false;
      socket.data.isGuest = true;
      socket.data.vipColor = "#ff2a85";
      socket.data.flashNick = { enabled: false, imageUrl: "" };
    } else {
      const account = accounts.get(session.accountId);
      if (!account) {
        socket.emit("auth-required", { error: "Hesap bulunamadı." });
        return;
      }
      if (account.banned) {
        socket.emit("auth-required", { error: "Hesabınız engellenmiştir." });
        return;
      }

      account.role = normalizeRoleName(account.role);
      account.flashNick = sanitizeFlashNick(account.flashNick, account.role, false);

      socket.data.authenticated = true;
      socket.data.accountId = account.id;
      socket.data.username = account.username;
      socket.data.role = account.role;
      socket.data.muted = Boolean(account.muted);
      socket.data.isGuest = false;
      socket.data.vipColor = HEX_COLOR_RE.test(account.vipColor || "") ? account.vipColor : "#ff2a85";
      socket.data.flashNick = account.flashNick;
    }

    if (
      !socket.data.isGuest &&
      canUseAnimatedFlashNick(socket.data.role, false) &&
      payload.flashNick &&
      typeof payload.flashNick === "object"
    ) {
      const incomingFlash = sanitizeFlashNick(payload.flashNick, socket.data.role, false);
      if (incomingFlash.enabled || incomingFlash.imageUrl) {
        socket.data.flashNick = incomingFlash;
        const acc = accounts.get(socket.data.accountId);
        if (acc) {
          acc.flashNick = incomingFlash;
          saveState();
        }
      }
    }

    const joined = attemptJoinRoom(socket, payload.room || "genel", payload.password || "");
    const activeRoom = joined ? socket.data.room : "genel";
    if (!joined) {
      socket.join("genel");
      socket.data.room = "genel";
    }

    socket.emit("welcome", {
      user: {
        accountId: socket.data.accountId,
        username: socket.data.username,
        role: socket.data.role,
        muted: isSocketMutedInRoom(socket, activeRoom),
        vipColor: socket.data.vipColor,
        flashNick: socket.data.flashNick,
        isGuest: socket.data.isGuest
      },
      users: getOnlineUsersList(),
      settings
    });

    if (canFullAdmin(socket.data.role)) {
      emitAdminStateToFullAdmins();
    }
    broadcastUsers();
  });

  socket.on("join-room", ({ room, password } = {}) => {
    if (!socket.data.authenticated) return;
    attemptJoinRoom(socket, room, password);
  });

  socket.on("update-vip-color", ({ color } = {}) => {
    if (!socket.data.authenticated) return;
    if (normalizeRoleName(socket.data.role) !== "VIP Üye") return;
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

  socket.on("update-vip-flash", (flashPayload = {}) => {
    if (!socket.data.authenticated) return;
    const role = normalizeRoleName(socket.data.role);
    const isGuest = Boolean(socket.data.isGuest);

    if (!canUseAnimatedFlashNick(role, isGuest)) {
      socket.emit("room-error", {
        message: "Animasyonlu flash nick özelliği Misafir Üye ve Kayıtlı Üye rollerinde kullanılamaz."
      });
      return;
    }

    const cleanFlash = sanitizeFlashNick(flashPayload, role, isGuest);
    socket.data.flashNick = cleanFlash;

    if (!isGuest && socket.data.accountId && accounts.has(socket.data.accountId)) {
      const acc = accounts.get(socket.data.accountId);
      acc.flashNick = cleanFlash;
      saveState();
    }

    io.emit("vip-flash-update", {
      accountId: socket.data.accountId,
      socketId: socket.id,
      flash: cleanFlash
    });
    broadcastUsers();
  });

  socket.on("hand-raise", ({ raised } = {}) => {
    if (!socket.data.authenticated) return;
    socket.data.handRaised = Boolean(raised);
    broadcastUsers();
  });

  socket.on("mic-state", ({ active, remainingSeconds } = {}) => {
    if (!socket.data.authenticated) return;
    if (active && isSocketMutedInRoom(socket, socket.data.room)) {
      socket.data.micActive = false;
      broadcastUsers();
      return;
    }
    socket.data.micActive = Boolean(active);
    if (typeof remainingSeconds === "number" && Number.isFinite(remainingSeconds)) {
      socket.data.remainingMicSeconds = Math.max(0, Math.min(MIC_LIMIT_SECONDS, Math.floor(remainingSeconds)));
    }
    if (socket.data.remainingMicSeconds <= 0) {
      socket.data.micActive = false;
    }
    broadcastUsers();
  });

  socket.on("update-blocks", ({ blockedIds } = {}) => {
    if (!socket.data.authenticated) return;
    socket.data.blockedIds = new Set(Array.isArray(blockedIds) ? blockedIds : []);
  });

  socket.on("typing-start", ({ room } = {}) => {
    if (!socket.data.authenticated) return;
    const targetRoom = String(room || socket.data.room || "genel");
    if (isSocketMutedInRoom(socket, targetRoom)) return;
    socket.to(targetRoom).emit("typing-update", {
      room: targetRoom,
      socketId: socket.id,
      username: socket.data.username,
      isTyping: true
    });
  });

  socket.on("typing-stop", ({ room } = {}) => {
    if (!socket.data.authenticated) return;
    const targetRoom = String(room || socket.data.room || "genel");
    socket.to(targetRoom).emit("typing-update", {
      room: targetRoom,
      socketId: socket.id,
      username: socket.data.username,
      isTyping: false
    });
  });

  socket.on("room-message", ({ room, text, vipColor, flashNick, replyTo } = {}) => {
    if (!socket.data.authenticated) return;
    const targetRoom = room || socket.data.room || "genel";
    if (isSocketMutedInRoom(socket, targetRoom)) {
      socket.emit("room-error", { message: "Susturulduğunuz için mesaj gönderemezsiniz." });
      return;
    }

    const cleanText = String(text || "").trim().slice(0, 1000);
    if (!cleanText) return;

    const cleanRole = normalizeRoleName(socket.data.role);
    const isGuest = Boolean(socket.data.isGuest);

    let cleanReplyTo = null;
    if (replyTo && typeof replyTo === "object") {
      const rText = String(replyTo.text || "").trim().slice(0, 200);
      const rAuthor = String(replyTo.fromName || "").trim().slice(0, 40);
      if (rText || rAuthor) {
        cleanReplyTo = {
          id: replyTo.id ? String(replyTo.id).slice(0, 120) : "",
          fromName: rAuthor || "Kullanıcı",
          text: rText
        };
      }
    }

    const effectiveFlash = canUseAnimatedFlashNick(cleanRole, isGuest)
      ? (flashNick && typeof flashNick === "object"
          ? sanitizeFlashNick(flashNick, cleanRole, isGuest)
          : socket.data.flashNick)
      : { enabled: false, imageUrl: "" };

    const msgPayload = {
      id: `msg_${Date.now()}_${crypto.randomBytes(4).toString("hex")}`,
      room: targetRoom,
      fromId: socket.id,
      accountId: socket.data.accountId,
      fromName: socket.data.username,
      role: cleanRole,
      vipColor: HEX_COLOR_RE.test(vipColor || "") ? vipColor : socket.data.vipColor,
      flashNick: effectiveFlash,
      replyTo: cleanReplyTo,
      text: cleanText,
      time: getTimeLabel()
    };

    for (const [, targetSocket] of io.sockets.sockets) {
      if (!targetSocket.data.authenticated) continue;
      if (targetSocket.data.room !== targetRoom) continue;
      if (targetSocket.data.blockedIds && targetSocket.data.blockedIds.has(socket.id)) continue;
      targetSocket.emit("room-message", msgPayload);
    }
  });

  socket.on("message-reaction", ({ messageId, room, emoji } = {}) => {
    if (!socket.data.authenticated) return;
    const cleanMsgId = String(messageId || "").trim().slice(0, 120);
    const cleanEmoji = String(emoji || "").trim().slice(0, 16);
    const targetRoom = String(room || socket.data.room || "genel");
    if (!cleanMsgId || !cleanEmoji) return;

    for (const [, targetSocket] of io.sockets.sockets) {
      if (!targetSocket.data.authenticated) continue;
      if (targetSocket.data.room !== targetRoom) continue;
      if (targetSocket.data.blockedIds && targetSocket.data.blockedIds.has(socket.id)) continue;
      targetSocket.emit("message-reaction", {
        messageId: cleanMsgId,
        room: targetRoom,
        emoji: cleanEmoji,
        fromId: socket.id,
        fromName: socket.data.username
      });
    }
  });

  socket.on("dm-message", ({ toId, text } = {}) => {
    if (!socket.data.authenticated) return;
    if (socket.data.muted) {
      socket.emit("room-error", { message: "Susturulduğunuz için özel mesaj gönderemezsiniz." });
      return;
    }

    const cleanText = String(text || "").trim().slice(0, 1000);
    const targetSocket = io.sockets.sockets.get(toId);
    if (!cleanText || !targetSocket || !targetSocket.data.authenticated) return;

    if (targetSocket.data.blockedIds && targetSocket.data.blockedIds.has(socket.id)) {
      return;
    }

    const dmPayload = {
      fromId: socket.id,
      toId: targetSocket.id,
      fromName: socket.data.username,
      text: cleanText,
      time: getTimeLabel()
    };

    targetSocket.emit("dm-message", dmPayload);
    socket.emit("dm-message", dmPayload);
  });

  socket.on("room-invite", ({ toId, room, password } = {}) => {
    if (!socket.data.authenticated) return;
    const targetSocket = io.sockets.sockets.get(toId);
    if (!targetSocket || !targetSocket.data.authenticated) return;

    if (targetSocket.data.blockedIds && targetSocket.data.blockedIds.has(socket.id)) {
      return;
    }

    targetSocket.emit("room-invite", {
      fromId: socket.id,
      fromName: socket.data.username,
      room: String(room || socket.data.room || "genel"),
      password: String(password || "")
    });
  });

  socket.on("music-sync", (data = {}) => {
    if (!socket.data.authenticated) return;
    if (!canBroadcastMusicDj(socket.data.role)) {
      socket.emit("room-error", {
        message: "Müzik senkronizasyonu için DJ / Yayın, Moderatör veya Yönetici rolü gerekir."
      });
      return;
    }
    const targetRoom = data.room || socket.data.room || "genel";
    socket.to(targetRoom).emit("music-sync", {
      room: targetRoom,
      action: data.action === "pause" ? "pause" : "play",
      url: String(data.url || "").slice(0, 500),
      time: Number(data.time) || 0
    });
  });

  socket.on("webrtc-offer", ({ toId, offer } = {}) => {
    if (!socket.data.authenticated || !toId || !offer) return;
    const targetSocket = io.sockets.sockets.get(toId);
    if (targetSocket?.data?.blockedIds?.has(socket.id)) return;
    io.to(toId).emit("webrtc-offer", { fromId: socket.id, offer });
  });

  socket.on("webrtc-answer", ({ toId, answer } = {}) => {
    if (!socket.data.authenticated || !toId || !answer) return;
    io.to(toId).emit("webrtc-answer", { fromId: socket.id, answer });
  });

  socket.on("webrtc-ice", ({ toId, candidate } = {}) => {
    if (!socket.data.authenticated || !toId || !candidate) return;
    io.to(toId).emit("webrtc-ice", { fromId: socket.id, candidate });
  });

  socket.on("update-theme", (patch = {}) => {
    if (!socket.data.authenticated || !canFullAdmin(socket.data.role)) return;

    const next = { ...settings };
    if (typeof patch.preset === "string") next.preset = patch.preset.slice(0, 32);
    if (HEX_COLOR_RE.test(patch.accentColor || "")) next.accentColor = patch.accentColor;
    if (HEX_COLOR_RE.test(patch.surfaceColor || "")) next.surfaceColor = patch.surfaceColor;
    if (HEX_COLOR_RE.test(patch.panelColor || "")) next.panelColor = patch.panelColor;

    settings = next;
    saveState();
    io.emit("theme-update", settings);
    emitAdminStateToFullAdmins();
  });

  socket.on("admin-set-room-bg", ({ room, background } = {}) => {
    if (!socket.data.authenticated || !canFullAdmin(socket.data.role)) return;
    const cleanRoom = String(room || "").trim().slice(0, 32);
    if (!cleanRoom) return;

    if (!settings.roomBackgrounds || typeof settings.roomBackgrounds !== "object") {
      settings.roomBackgrounds = {};
    }

    const cleanBg = background === null ? null : sanitizeRoomBackground(background);
    if (cleanBg) {
      settings.roomBackgrounds[cleanRoom] = cleanBg;
    } else {
      delete settings.roomBackgrounds[cleanRoom];
    }

    saveState();
    io.emit("room-background-update", {
      room: cleanRoom,
      background: cleanBg
    });
    emitAdminStateToFullAdmins();
  });

  socket.on("mod-room-action", ({ action, targetSocketId, room } = {}) => {
    if (!socket.data.authenticated || !canModerateRoom(socket.data.role)) return;
    const targetSocket = io.sockets.sockets.get(targetSocketId);
    if (!targetSocket || !targetSocket.data.authenticated) return;

    const targetRole = normalizeRoleName(targetSocket.data.role);
    const actorRole = normalizeRoleName(socket.data.role);
    if (targetRole === "Kurucu" || targetRole === "Yönetici") return;
    if (actorRole === "Moderatör" && targetRole === "Moderatör") return;

    const targetRoom = String(room || targetSocket.data.room || "genel");

    if (action === "toggle-room-mute") {
      const key = `${targetRoom}::${targetSocket.id}`;
      const accKey = targetSocket.data.accountId
        ? `${targetRoom}::${targetSocket.data.accountId}`
        : null;

      const currentlyMuted =
        isSocketMutedInRoom(targetSocket, targetRoom) || roomMutedSockets.has(key);

      if (currentlyMuted) {
        roomMutedSockets.delete(key);
        if (accKey) roomMutedAccounts.delete(accKey);
        if (!targetSocket.data.isGuest && targetSocket.data.accountId && accounts.has(targetSocket.data.accountId)) {
          accounts.get(targetSocket.data.accountId).muted = false;
          saveState();
        }
        targetSocket.data.muted = false;
      } else {
        roomMutedSockets.add(key);
        if (accKey) roomMutedAccounts.add(accKey);
        if (!targetSocket.data.isGuest && targetSocket.data.accountId && accounts.has(targetSocket.data.accountId)) {
          accounts.get(targetSocket.data.accountId).muted = true;
          saveState();
        }
        targetSocket.data.muted = true;
        targetSocket.data.micActive = false;
      }

      const nowMuted = isSocketMutedInRoom(targetSocket, targetRoom);
      targetSocket.emit("room-mute-state", { muted: nowMuted, room: targetRoom });
      io.to(targetRoom).emit("system-message", {
        room: targetRoom,
        text: nowMuted
          ? `${targetSocket.data.username}, ${socket.data.username} (${actorRole}) tarafından susturuldu.`
          : `${targetSocket.data.username} kullanıcısının susturulması ${socket.data.username} tarafından kaldırıldı.`
      });
      broadcastUsers();
    } else if (action === "kick-from-room") {
      if (targetSocket.data.room === targetRoom) {
        targetSocket.leave(targetRoom);
        targetSocket.join("genel");
        targetSocket.data.room = "genel";
        targetSocket.data.micActive = false;
        targetSocket.emit("kicked", {
          reason: `#${targetRoom} odasından ${socket.data.username} (${actorRole}) tarafından çıkarıldınız.`
        });
        io.to(targetRoom).emit("system-message", {
          room: targetRoom,
          text: `${targetSocket.data.username} odadan çıkarıldı.`
        });
        broadcastUsers();
      }
    }
  });

  socket.on("admin-set-role", ({ accountId, role } = {}) => {
    if (!socket.data.authenticated || !canFullAdmin(socket.data.role)) return;
    const targetAcc = accounts.get(accountId);
    if (!targetAcc) return;

    const cleanRole = normalizeRoleName(role);
    if (cleanRole === "Kurucu") return;
    if (normalizeRoleName(socket.data.role) === "Yönetici" && cleanRole === "Yönetici") return;
    if (!ROLE_HIERARCHY.includes(cleanRole) || cleanRole === "Misafir Üye") return;

    targetAcc.role = cleanRole;
    if (!canUseAnimatedFlashNick(cleanRole, false)) {
      targetAcc.flashNick = { enabled: false, imageUrl: "" };
    }
    saveState();

    for (const [, s] of io.sockets.sockets) {
      if (s.data.accountId === accountId) {
        s.data.role = cleanRole;
        if (!canUseAnimatedFlashNick(cleanRole, false)) {
          s.data.flashNick = { enabled: false, imageUrl: "" };
        }
        s.emit("role-updated", { role: cleanRole, accountId });
      }
    }

    broadcastUsers();
    emitAdminStateToFullAdmins();
  });

  socket.on("admin-action", ({ action, accountId } = {}) => {
    if (!socket.data.authenticated || !canFullAdmin(socket.data.role)) return;

    if (action === "toggle-room-lock") {
      settings.roomLocked = !settings.roomLocked;
      saveState();
      io.emit("theme-update", settings);
      emitAdminStateToFullAdmins();
      return;
    }

    const targetAcc = accounts.get(accountId);
    if (!targetAcc || normalizeRoleName(targetAcc.role) === "Kurucu") return;

    if (action === "toggle-mute") {
      targetAcc.muted = !targetAcc.muted;
      saveState();
      for (const [, s] of io.sockets.sockets) {
        if (s.data.accountId === accountId) {
          s.data.muted = targetAcc.muted;
          if (targetAcc.muted) s.data.micActive = false;
          s.emit("room-mute-state", { muted: targetAcc.muted, room: s.data.room || "genel" });
        }
      }
    } else if (action === "toggle-ban") {
      targetAcc.banned = !targetAcc.banned;
      saveState();
      if (targetAcc.banned) {
        for (const [tok, sess] of sessions.entries()) {
          if (sess.accountId === accountId) sessions.delete(tok);
        }
        saveState();
        for (const [, s] of io.sockets.sockets) {
          if (s.data.accountId === accountId) {
            s.emit("auth-required", { error: "Hesabınız engellendi." });
            s.disconnect(true);
          }
        }
      }
    }

    broadcastUsers();
    emitAdminStateToFullAdmins();
  });

  socket.on("disconnect", () => {
    if (socket.data.authenticated) {
      const r = socket.data.room || "genel";
      io.to(r).emit("typing-update", {
        room: r,
        socketId: socket.id,
        username: socket.data.username,
        isTyping: false
      });
      io.to(r).emit("system-message", {
        room: r,
        text: `${socket.data.username} ayrıldı.`
      });
    }
    broadcastUsers();
  });
});

server.listen(PORT, () => {
  console.log(`SpeakyChat sunucusu http://localhost:${PORT} adresinde çalışıyor`);
});
