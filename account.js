(() => {
  "use strict";
  const USERS = "ragelet_users", CURRENT = "ragelet_current_user", REMEMBERED = "ragelet_remembered_username";
  const $ = id => document.getElementById(id);
  const enc = new TextEncoder();
  const nameOk = v => /^[A-Za-z0-9_]{3,20}$/.test(v);
  const canCrypto = () => !!(window.crypto && crypto.subtle);

  /* ---- storage (null-prototype object so names like "__proto__" are safe) ---- */
  const loadUsers = () => {
    let o = {};
    try { o = JSON.parse(localStorage.getItem(USERS) || "{}"); } catch (e) {}
    return Object.assign(Object.create(null), o);
  };
  const saveUsers = u => localStorage.setItem(USERS, JSON.stringify(u));

  /* the two admin accounts (stored as salted hashes, never plain passwords) */
  const SEED = { ethan32: ["Ethan32", "pb1$35310fcf42c4998f95aa964b7265bda6$e8b94ef8b9bc1fe6b93643c8bc21ceb59a40de26bd7f3d872913ba756d1cd4c4"], perfectpenguino: ["Perfectpenguino", "pb1$0ce477b007de21503f0a8a007d5c4de2$b4214af6920a7cbc179a435f8941703e8c3f17d17ced3a484056ba57e33e843b"] };
  try {
    const all = loadUsers(); let changed = false;
    for (const k in SEED) if (!all[k]) { all[k] = { username: SEED[k][0], passwordHash: SEED[k][1], tokens: 500 }; changed = true; }
    if (changed) saveUsers(all);
  } catch (e) {}

  /* ---- hashing: salted PBKDF2, with support for the old rg_ hashes ---- */
  const legacy = p => { let h = 0; for (let i = 0; i < p.length; i++) { h = ((h << 5) - h) + p.charCodeAt(i); h |= 0; } return "rg_" + Math.abs(h).toString(16); };
  const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, "0")).join("");
  async function derive(pw, saltHex) {
    const salt = Uint8Array.from(saltHex.match(/../g).map(h => parseInt(h, 16)));
    const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
    return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: 150000 }, key, 256));
  }
  async function makeHash(pw) {
    if (!canCrypto()) return legacy(pw);
    const salt = hex(crypto.getRandomValues(new Uint8Array(16)));
    return "pb1$" + salt + "$" + await derive(pw, salt);
  }
  async function check(pw, stored) {
    if (stored.startsWith("rg_")) return stored === legacy(pw);
    const [v, salt, h] = stored.split("$");
    return v === "pb1" && canCrypto() && await derive(pw, salt) === h;
  }

  /* ---- form helpers ---- */
  const box = el => el.closest(".input-box");
  function fieldErr(el, text) { box(el).classList.add("invalid"); el.setAttribute("aria-invalid", "true"); const h = box(el).querySelector(".hint"); h.className = "hint"; h.textContent = text; }
  function fieldClear(el) { box(el).classList.remove("invalid"); el.removeAttribute("aria-invalid"); const h = box(el).querySelector(".hint"); h.className = "hint"; h.textContent = ""; }
  const msg = (text, kind) => { const m = $("msg"); m.className = "form-msg" + (kind ? " " + kind : ""); m.textContent = text || ""; };
  function shake() { const c = document.querySelector(".card"); c.classList.remove("shake"); void c.offsetWidth; c.classList.add("shake"); }
  function busy(form, on, label) {
    const b = form.querySelector(".btn-submit");
    if (on) { b.dataset.label = b.textContent; b.textContent = label; } else if (b.dataset.label) b.textContent = b.dataset.label;
    b.disabled = on;
  }
  document.querySelectorAll("[data-toggle]").forEach(btn => btn.addEventListener("click", () => {
    const i = $(btn.dataset.toggle), show = i.type === "password";
    i.type = show ? "text" : "password";
    btn.textContent = show ? "Hide" : "Show";
    btn.setAttribute("aria-label", (show ? "Hide" : "Show") + " password");
  }));
  document.querySelectorAll(".control input").forEach(i => i.addEventListener("input", () => { fieldClear(i); msg(""); }));

  /* ================= LOGIN ================= */
  const lf = $("login-form");
  if (lf) {
    const u = $("login-username"), p = $("login-password"), rem = $("remember");
    try { const r = localStorage.getItem(REMEMBERED); if (r) { u.value = r; rem.checked = true; p.focus(); } } catch (e) {}

    const bubble = $("mascot-text"), lines = ["Hey Welcome Back!", "Get ready for more fun!"];
    let n = 0;
    setInterval(() => {
      bubble.classList.add("fade");
      setTimeout(() => { n = (n + 1) % lines.length; bubble.textContent = lines[n]; bubble.classList.remove("fade"); }, 300);
    }, 3200);
    const apple = document.querySelector(".apple-mascot");
    p.addEventListener("focus", () => apple.classList.add("shy"));
    p.addEventListener("blur", () => apple.classList.remove("shy"));

    lf.addEventListener("submit", async e => {
      e.preventDefault(); msg("");
      let bad = false;
      if (!u.value.trim()) { fieldErr(u, "Enter your username."); bad = true; }
      if (!p.value) { fieldErr(p, "Enter your password."); bad = true; }
      if (bad) { shake(); return; }
      busy(lf, true, "Logging in...");
      try {
        const users = loadUsers(), key = u.value.trim().toLowerCase(), user = users[key];
        const ok = !!user && typeof user.passwordHash === "string" && await check(p.value, user.passwordHash);
        if (!ok) { busy(lf, false); shake(); msg("Invalid username or password.", "err"); return; }
        if (user.banned) { busy(lf, false); shake(); msg("This account is banned." + (user.banReason ? " Reason: " + user.banReason : ""), "err"); return; }
        if (user.passwordHash.startsWith("rg_") && canCrypto()) { user.passwordHash = await makeHash(p.value); saveUsers(users); }
        if (rem.checked) localStorage.setItem(REMEMBERED, user.username || key); else localStorage.removeItem(REMEMBERED);
        localStorage.setItem(CURRENT, key);
        msg("Welcome back!", "ok");
        location.href = "dashboard.html";
      } catch (err) { busy(lf, false); msg("Your browser is blocking storage, so we can't log you in.", "err"); }
    });
  }

  /* ================= REGISTER ================= */
  const rf = $("register-form");
  if (rf) {
    const u = $("reg-username"), p = $("reg-password"), c = $("reg-confirm"), meter = $("meter"), ml = $("meter-label");
    const labels = ["Use at least 8 characters", "Too weak", "Okay", "Good", "Strong"];
    const score = v => v.length < 8 ? 0 : 1 + (/[a-z]/.test(v) && /[A-Z]/.test(v)) + /\d/.test(v) + (/[^A-Za-z0-9]/.test(v) || v.length >= 12);
    p.addEventListener("input", () => { const s = score(p.value); meter.dataset.l = s; ml.textContent = p.value ? labels[s] : labels[0]; });
    u.addEventListener("input", () => {
      const v = u.value.trim();
      if (!nameOk(v)) return;
      const h = box(u).querySelector(".hint");
      if (loadUsers()[v.toLowerCase()]) fieldErr(u, "That username is taken.");
      else { h.className = "hint ok"; h.textContent = "Nice, that name is free!"; }
    });
    const bubble = document.querySelector(".speech-bubble");
    let bt; document.querySelectorAll("input").forEach(i => i.addEventListener("focus", () => {
      bubble.textContent = i === u ? "Pick a cool name!" : i === p ? "Make it a good one!" : "Almost there!";
      clearTimeout(bt); bt = setTimeout(() => bubble.textContent = "You're gonna have a lot of fun!", 4000);
    }));

    rf.addEventListener("submit", async e => {
      e.preventDefault(); msg("");
      const name = u.value.trim(); let bad = false;
      if (!nameOk(name)) { fieldErr(u, "Use 3-20 letters, numbers or underscores."); bad = true; }
      if (p.value.length < 8) { fieldErr(p, "Passwords need at least 8 characters."); bad = true; }
      if (c.value !== p.value || !c.value) { fieldErr(c, "Passwords do not match."); bad = true; }
      if (bad) { shake(); return; }
      busy(rf, true, "Creating...");
      try {
        const users = loadUsers(), key = name.toLowerCase();
        if (users[key]) { busy(rf, false); fieldErr(u, "That username is taken."); shake(); return; }
        users[key] = { username: name, passwordHash: await makeHash(p.value), tokens: 500 };
        saveUsers(users);
        localStorage.setItem(CURRENT, key);
        msg("Account created! Taking you in...", "ok");
        location.href = "dashboard.html";
      } catch (err) { busy(rf, false); msg("Your browser is blocking storage, so we can't make your account.", "err"); }
    });
  }
  window.RageAccounts = { makeHash, check, loadUsers, saveUsers };
})();