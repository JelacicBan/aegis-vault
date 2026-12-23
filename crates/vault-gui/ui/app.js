"use strict";

(() => {
  const tauriCore = window.__TAURI__?.core;
  const tauriEvent = window.__TAURI__?.event;
  const tauriDialog = window.__TAURI__?.dialog;

  const invoke = (cmd, args = {}) => {
    if (!tauriCore) {
      return Promise.reject("Tauri runtime unavailable");
    }
    return tauriCore.invoke(cmd, args);
  };

  // =========================================================================
  // Application State
  // =========================================================================
  const state = {
    status: null,
    filter: "all",        // "all" | "favorites" | "totp" | "tag:<name>"
    search: "",
    entries: [],
    selectedId: null,
    detail: null,
    revealPassword: false,
    showHistory: false,
    genMode: "random",
    genValue: "",
    clipTimer: null,
    clipEndTime: 0,
    clipDurationMs: 15000,
    clipLabel: "Passwort",
    toastTimer: null,
  };

  const AVATAR_GRADIENTS = [
    "linear-gradient(135deg, #0ea5e9, #2563eb)",
    "linear-gradient(135deg, #6366f1, #8b5cf6)",
    "linear-gradient(135deg, #10b981, #059669)",
    "linear-gradient(135deg, #f59e0b, #ea580c)",
    "linear-gradient(135deg, #ec4899, #be185d)",
    "linear-gradient(135deg, #14b8a6, #0284c7)",
  ];

  const $ = (id) => document.getElementById(id);

  // =========================================================================
  // Helpers
  // =========================================================================
  function escapeHtml(str) {
    return String(str ?? "")
      .replaceAll("&", "&amp;")
      .replaceAll("<", "&lt;")
      .replaceAll(">", "&gt;")
      .replaceAll('"', "&quot;")
      .replaceAll("'", "&#39;");
  }

  function avatarStyle(title) {
    let hash = 0;
    for (let i = 0; i < title.length; i++) {
      hash = (hash * 31 + title.charCodeAt(i)) >>> 0;
    }
    const bg = AVATAR_GRADIENTS[hash % AVATAR_GRADIENTS.length];
    const clean = title.trim();
    const parts = clean.split(/\s+/).filter(Boolean);
    const initials =
      parts.length >= 2
        ? (parts[0][0] + parts[1][0]).toUpperCase()
        : (clean.slice(0, 2) || "?").toUpperCase();
    return { bg, initials };
  }

  function formatSyntaxPassword(pw) {
    let html = "";
    for (const ch of pw) {
      const safe = escapeHtml(ch);
      if (/[0-9]/.test(ch)) {
        html += `<span class="pw-digit">${safe}</span>`;
      } else if (/[A-Za-z]/.test(ch)) {
        html += `<span class="pw-letter">${safe}</span>`;
      } else {
        html += `<span class="pw-symbol">${safe}</span>`;
      }
    }
    return html;
  }

  function formatTimestamp(unixSecs) {
    if (!unixSecs) return "—";
    try {
      return new Date(unixSecs * 1000).toLocaleString("de-DE", {
        day: "2-digit",
        month: "2-digit",
        year: "numeric",
        hour: "2-digit",
        minute: "2-digit",
      });
    } catch {
      return "—";
    }
  }

  function showToast(msg, kind = "info") {
    const el = $("toast-hud");
    el.textContent = msg;
    el.className = `toast-hud ${kind}`;
    el.classList.remove("hidden");
    clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => el.classList.add("hidden"), 3800);
  }

  function setButtonLoading(btn, loading) {
    btn.disabled = loading;
    btn.querySelector(".spinner")?.classList.toggle("hidden", !loading);
  }

  function showView(viewId) {
    for (const id of ["view-create", "view-backup", "view-locked", "view-main"]) {
      $(id).classList.toggle("hidden", id !== viewId);
    }
  }

  function formatTimer(secs) {
    const s = Math.max(0, Math.floor(secs));
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return `${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
  }

  // =========================================================================
  // Private Clipboard HUD (backed by vault_os::ClipboardGuard)
  // =========================================================================
  async function copyWithAutoClear(label, value, triggerBtn = null) {
    try {
      const secs = await invoke("copy_secret", { value });
      state.clipLabel = label;
      state.clipDurationMs = secs * 1000;
      state.clipEndTime = Date.now() + state.clipDurationMs;
      $("clipboard-hud").classList.remove("hidden");
      updateClipboardHud();
      if (!state.clipTimer) {
        state.clipTimer = setInterval(updateClipboardHud, 200);
      }
      if (triggerBtn) {
        const orig = triggerBtn.textContent;
        triggerBtn.textContent = "✓ Kopiert";
        triggerBtn.classList.add("copied");
        setTimeout(() => {
          triggerBtn.textContent = orig;
          triggerBtn.classList.remove("copied");
        }, 1600);
      }
    } catch (err) {
      showToast(`Zwischenablage-Fehler: ${err}`, "error");
    }
  }

  function updateClipboardHud() {
    const leftMs = state.clipEndTime - Date.now();
    if (leftMs <= 0) {
      hideClipboardHud();
      return;
    }
    const secs = Math.ceil(leftMs / 1000);
    const pct = Math.max(0, Math.min(100, (leftMs / state.clipDurationMs) * 100));
    $("clip-hud-text").textContent = `${state.clipLabel} kopiert · Löscht in ${secs}s`;
    $("clip-bar-fill").style.width = `${pct}%`;
  }

  function hideClipboardHud() {
    clearInterval(state.clipTimer);
    state.clipTimer = null;
    $("clipboard-hud").classList.add("hidden");
  }

  // =========================================================================
  // Sync Status, Entry List & Detail
  // =========================================================================
  function updateLockUsbPill(st, usbBadgeOverride = undefined) {
    const pill = $("lock-usb-pill");
    const txt = $("lock-usb-text");
    const skGroup = $("unlock-sk-group");
    const manualBtn = $("btn-toggle-manual-sk");

    const detected = usbBadgeOverride !== undefined ? usbBadgeOverride : st.usb_detected;

    if (st.portable_mode) {
      pill.className = "usb-status-pill portable";
      txt.textContent = "Portable Top-Secret USB · Zero-Footprint aktiv";
      skGroup.classList.add("hidden");
      manualBtn.classList.add("hidden");
      return;
    }

    if (detected) {
      pill.className = "usb-status-pill";
      txt.textContent = `USB-Hardware-Key verbunden: ${detected.drive_root} (${detected.label})`;
      skGroup.classList.add("hidden");
      manualBtn.classList.add("hidden");
    } else if (st.usb_required || !st.key_exists) {
      pill.className = "usb-status-pill waiting";
      txt.textContent = "Bitte Aegis-USB-Hardware-Key einstecken...";
      manualBtn.classList.remove("hidden");
    } else {
      pill.className = "usb-status-pill hidden";
      skGroup.classList.add("hidden");
      manualBtn.classList.add("hidden");
    }
  }

  function highlightProCard() {
    const card = $("pro-license-card");
    if (!card) return;
    card.classList.add("pro-highlight");
    $("pro-key-input")?.focus();
    setTimeout(() => card.classList.remove("pro-highlight"), 2200);
  }

  function handleProAwareError(err, fallbackPrefix = "") {
    const msg = String(err);
    if (msg.includes("PRO_REQUIRED:")) {
      const clean = msg.replace(/^.*PRO_REQUIRED:\s*/, "");
      highlightProCard();
      showToast(clean, "error");
      return true;
    }
    showToast(fallbackPrefix ? `${fallbackPrefix}${msg}` : msg, "error");
    return false;
  }

  function syncTopSecretUi(st) {
    const badge = $("nav-mode-badge");
    const badgeText = $("nav-mode-badge-text");
    if (st.portable_mode) {
      badge.className = "nav-mode-badge portable";
      badgeText.textContent = "PORTABLE USB · ZERO-FOOTPRINT";
    } else if (st.usb_active) {
      badge.className = "nav-mode-badge";
      badgeText.textContent = `USB-KEY · ${st.usb_active.drive_root}`;
    } else {
      badge.className = "nav-mode-badge hidden";
    }

    // Open-Core Pro License UI sync
    const isPro = Boolean(st.pro_active);
    const tierLabel = st.license_tier || "PRO";
    const navEd = $("nav-edition-badge");
    if (navEd) {
      navEd.textContent = isPro ? tierLabel : "FREE";
      navEd.classList.toggle("pro", isPro);
    }
    const infoEd = $("info-edition");
    if (infoEd) {
      infoEd.textContent = isPro
        ? `Aegis Vault ${tierLabel} (${st.license_id || "Offline Ed25519"})`
        : "Standard (Free)";
    }
    const proCard = $("pro-license-card");
    const proPill = $("pro-status-pill");
    if (proCard && proPill) {
      proCard.classList.toggle("pro-unlocked", isPro);
      proPill.textContent = isPro
        ? (window.AegisI18n?.t("pro.activeBadge") || "PRO AKTIV")
        : (window.AegisI18n?.t("pro.freeBadge") || "STANDARD (FREE)");
      proPill.className = isPro ? "pill-badge active" : "pill-badge";
      $("pro-activate-row")?.classList.toggle("hidden", isPro);
      $("pro-active-row")?.classList.toggle("hidden", !isPro);
      if (isPro && $("pro-key-meta")) {
        $("pro-key-meta").textContent = `Tier: ${tierLabel} · Key ID: ${st.license_id || "—"} · Ed25519 Offline Verified`;
      }
    }

    const tsDot = $("nav-ts-dot");
    tsDot.classList.toggle("off", !st.privacy_shield && !st.usb_active && !st.portable_mode);
    tsDot.title = st.privacy_shield
      ? "Privacy Shield aktiv (Anti-Screenshot)"
      : "Privacy Shield deaktiviert";

    $("toggle-privacy-shield").checked = !!st.privacy_shield;
    $("toggle-dead-mans-switch").checked = !!st.dead_mans_switch;

    const usbPill = $("ts-usb-mode-pill");
    if (st.portable_mode) {
      usbPill.textContent = "Portable USB";
      usbPill.className = "pill-badge cyan";
    } else if (st.usb_required) {
      usbPill.textContent = "Nur mit USB (2FA)";
      usbPill.className = "pill-badge active";
    } else if (st.usb_active) {
      usbPill.textContent = `USB aktiv (${st.usb_active.drive_root})`;
      usbPill.className = "pill-badge active";
    } else {
      usbPill.textContent = "Standard-Modus";
      usbPill.className = "pill-badge";
    }

    $("btn-restore-standard").classList.toggle("hidden", !st.usb_required || st.portable_mode);
    $("usb-remove-local-wrap").classList.toggle("hidden", st.portable_mode);

    const duressPill = $("ts-duress-pill");
    if (st.duress_configured) {
      duressPill.textContent = "Aktiv (Slot B)";
      duressPill.className = "pill-badge active";
      $("btn-remove-duress").classList.remove("hidden");
    } else {
      duressPill.textContent = "Nicht eingerichtet";
      duressPill.className = "pill-badge";
      $("btn-remove-duress").classList.add("hidden");
    }

    const parts = [];
    if (st.portable_mode) parts.push("Portable USB");
    else if (st.usb_required) parts.push("USB-2FA-Modus");
    else parts.push("Standard-Modus");
    parts.push(isPro ? `${tierLabel} Lizenz` : "Free Edition");
    if (st.privacy_shield) parts.push("Privacy Shield AN");
    if (st.dead_mans_switch && (st.usb_active || st.portable_mode)) parts.push("Dead-Man's Switch AN");
    $("ts-mode-summary").textContent = parts.join(" · ");
  }

  async function refreshStatus() {
    const st = await invoke("get_status");
    state.status = st;

    $("create-vault-path").textContent = st.vault_path;
    $("lock-vault-path").textContent = st.vault_path;
    updateLockUsbPill(st);

    if (st.warnings && st.warnings.length > 0) {
      $("lock-warning").textContent = st.warnings[0];
      $("lock-warning").classList.remove("hidden");
    }

    if (st.unlocked) {
      $("count-all").textContent = st.entry_count;
      $("count-fav").textContent = st.favorites_count;
      $("count-totp").textContent = st.totp_count;
      $("auto-lock-timer").textContent = formatTimer(st.remaining_lock_secs);
      $("info-vault-path").textContent = st.vault_path;
      $("info-key-path").textContent = st.key_path;
      $("info-key-gen").textContent = `Generation #${st.key_generation}`;
      if ($("info-app-version") && st.app_version) {
        $("info-app-version").textContent = `v${st.app_version}`;
      }
      $("select-autolock").value = String(st.auto_lock_secs);
      renderNavTags(st.tags);
      syncTopSecretUi(st);
    }

    return st;
  }

  function renderNavTags(tags) {
    const section = $("nav-tags-section");
    const list = $("nav-tags-list");
    if (!tags || tags.length === 0) {
      section.classList.add("hidden");
      list.innerHTML = "";
      return;
    }
    section.classList.remove("hidden");
    list.innerHTML = tags
      .map((t) => {
        const key = `tag:${t.name}`;
        const active = state.filter === key ? "active" : "";
        return `<button class="nav-item ${active}" data-filter="${escapeHtml(key)}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>
          <span>${escapeHtml(t.name)}</span>
          <span class="nav-count">${t.count}</span>
        </button>`;
      })
      .join("");
  }

  async function refreshEntries() {
    const favoritesOnly = state.filter === "favorites";
    const totpOnly = state.filter === "totp";
    const tag = state.filter.startsWith("tag:") ? state.filter.slice(4) : null;

    const headingMap = {
      all: "Alle Einträge",
      favorites: "Favoriten",
      totp: "2FA / TOTP",
    };
    $("list-heading").textContent = tag ? `Tag: #${tag}` : (headingMap[state.filter] || "Einträge");

    const entries = await invoke("list_entries", {
      query: state.search,
      tag,
      favoritesOnly,
      totpOnly,
    });
    state.entries = entries;
    $("list-visible-count").textContent = entries.length;
    renderEntryList();

    if (state.selectedId && entries.some((e) => e.id === state.selectedId)) {
      await loadDetail(state.selectedId);
    } else if (entries.length > 0) {
      state.selectedId = entries[0].id;
      renderEntryList();
      await loadDetail(state.selectedId);
    } else {
      state.selectedId = null;
      state.detail = null;
      $("detail-content").classList.add("hidden");
      $("detail-empty").classList.remove("hidden");
    }
  }

  function renderEntryList() {
    const container = $("entry-list");
    if (state.entries.length === 0) {
      container.innerHTML = `<div style="padding:28px 14px;text-align:center;color:var(--text-muted);font-size:13px;">Keine passenden Einträge</div>`;
      return;
    }
    container.innerHTML = state.entries
      .map((e) => {
        const { bg, initials } = avatarStyle(e.title);
        const sel = e.id === state.selectedId ? "selected" : "";
        const star = e.favorite ? `<span class="star-dot">★</span>` : "";
        const totp = e.has_totp ? `<span class="badge-2fa">2FA</span>` : "";
        return `<div class="entry-row ${sel}" data-entry-id="${escapeHtml(e.id)}">
          <div class="avatar" style="background:${bg}">${escapeHtml(initials)}</div>
          <div class="entry-row-info">
            <div class="entry-row-top">
              ${star}
              <span class="entry-row-title">${escapeHtml(e.title)}</span>
              ${totp}
            </div>
            <div class="entry-row-sub">${escapeHtml(e.username || e.url || "Kein Benutzername")}</div>
          </div>
        </div>`;
      })
      .join("");
  }

  async function loadDetail(id) {
    const detail = await invoke("get_entry", { id });
    state.detail = detail;
    state.revealPassword = false;
    state.showHistory = false;
    renderDetail();
  }

  function renderDetail() {
    const d = state.detail;
    if (!d) {
      $("detail-content").classList.add("hidden");
      $("detail-empty").classList.remove("hidden");
      return;
    }
    $("detail-empty").classList.add("hidden");
    $("detail-content").classList.remove("hidden");

    const { bg, initials } = avatarStyle(d.title);
    const av = $("detail-avatar");
    av.style.background = bg;
    av.textContent = initials;

    $("detail-title").textContent = d.title;
    $("detail-url-sub").textContent = d.url || d.username || "Lokaler Eintrag";
    $("btn-detail-fav").classList.toggle("is-fav", d.favorite);

    $("detail-username").textContent = d.username || "—";
    $("btn-copy-user").classList.toggle("hidden", !d.username);

    renderDetailPassword();

    // TOTP
    if (d.has_totp && d.totp) {
      $("detail-totp-block").classList.remove("hidden");
      updateTotpWidget(d.totp.code, d.totp.remaining_secs);
    } else {
      $("detail-totp-block").classList.add("hidden");
    }

    // URL
    if (d.url) {
      $("detail-url-block").classList.remove("hidden");
      $("detail-url").textContent = d.url;
    } else {
      $("detail-url-block").classList.add("hidden");
    }

    // Tags & Notes
    const hasTags = d.tags && d.tags.length > 0;
    const hasNotes = Boolean(d.notes);
    $("detail-extra-card").classList.toggle("hidden", !hasTags && !hasNotes);
    $("detail-tags-block").classList.toggle("hidden", !hasTags);
    $("detail-notes-block").classList.toggle("hidden", !hasNotes);
    if (hasTags) {
      $("detail-tags").innerHTML = d.tags
        .map((t) => `<span class="tag-chip">#${escapeHtml(t)}</span>`)
        .join("");
    }
    if (hasNotes) {
      $("detail-notes").textContent = d.notes;
    }

    // Password history
    if (d.history && d.history.length > 0) {
      $("detail-history-card").classList.remove("hidden");
      $("detail-history-label").textContent = `PASSWORT-VERLAUF (${d.history.length} frühere Versionen)`;
      $("btn-toggle-history").textContent = state.showHistory ? "Ausblenden" : "Anzeigen";
      $("detail-history-list").classList.toggle("hidden", !state.showHistory);
      if (state.showHistory) {
        $("detail-history-list").innerHTML = d.history
          .map(
            (h, idx) => `<div class="history-item">
              <span class="mono-pw">${state.revealPassword ? formatSyntaxPassword(h.password) : "••••••••••••"}</span>
              <span class="muted small">${formatTimestamp(h.changed_at)}</span>
              <button type="button" class="btn-copy btn-sm" data-copy-hist="${idx}">Kopieren</button>
            </div>`
          )
          .join("");
      }
    } else {
      $("detail-history-card").classList.add("hidden");
    }

    $("detail-created").textContent = `Erstellt: ${formatTimestamp(d.created_at)}`;
    $("detail-updated").textContent = `Aktualisiert: ${formatTimestamp(d.updated_at)}`;
  }

  function renderDetailPassword() {
    const d = state.detail;
    if (!d) return;
    const pwEl = $("detail-password");
    if (state.revealPassword) {
      pwEl.innerHTML = formatSyntaxPassword(d.password);
    } else {
      pwEl.textContent = "••••••••••••••••";
    }
    $("btn-toggle-reveal").textContent = state.revealPassword ? "Verbergen" : "Zeigen";

    const pill = $("detail-pw-strength");
    if (d.password_score >= 4) {
      pill.textContent = "Sehr stark · 4/4";
      pill.className = "pill-strength";
    } else if (d.password_score === 3) {
      pill.textContent = "Gut · 3/4";
      pill.className = "pill-strength medium";
    } else {
      pill.textContent = `Schwach · ${d.password_score}/4`;
      pill.className = "pill-strength weak";
    }
  }

  function updateTotpWidget(code, remSecs) {
    const formatted = code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code;
    $("detail-totp-code").textContent = formatted;
    $("detail-totp-secs").textContent = String(remSecs);
    const ring = $("totp-ring-fg");
    const circumference = 94.25;
    const offset = circumference * (1 - Math.max(0, Math.min(30, remSecs)) / 30);
    ring.style.strokeDashoffset = String(offset);
    ring.classList.toggle("expiring", remSecs <= 5);
  }

  // =========================================================================
  // Drawers & Modals
  // =========================================================================
  function applyEntryTemplate(tpl) {
    document.querySelectorAll("[data-entry-tpl]").forEach((b) => {
      b.classList.toggle("active", b.dataset.entryTpl === tpl);
    });
    if ($("entry-id").value) return; // Don't overwrite existing entry fields when editing
    const titleEl = $("entry-title");
    const userEl = $("entry-username");
    const urlEl = $("entry-url");
    const tagsEl = $("entry-tags");
    const notesEl = $("entry-notes");

    if (tpl === "crypto") {
      titleEl.placeholder = "z. B. Ledger / Hardware Wallet Seed";
      userEl.placeholder = "Wallet-Name / Netzwerk (BTC, ETH, SOL)";
      urlEl.placeholder = "Optional: Explorer / Wallet-URL";
      if (!tagsEl.value.trim()) tagsEl.value = "crypto-seed, wichtig";
      if (!notesEl.value.trim()) {
        notesEl.value = "Seed-Phrase (12 / 24 Wörter):\n1-6:\n7-12:\n\nPassphrase / Derivation Path:\n";
      }
    } else if (tpl === "card") {
      titleEl.placeholder = "z. B. Hausbank Girokonto / Visa Kreditkarte";
      userEl.placeholder = "IBAN / Kartennummer / Kontoinhaber";
      urlEl.placeholder = "https://banking.example.de";
      if (!tagsEl.value.trim()) tagsEl.value = "finanzen, karte";
      if (!notesEl.value.trim()) {
        notesEl.value = "IBAN / BIC:\nKartennummer:\nGültig bis / CVV:\nPIN / Telefon-Banking-Code:\n";
      }
    } else if (tpl === "note") {
      titleEl.placeholder = "z. B. WLAN-Router, Reisepass, Tresor-Code";
      userEl.placeholder = "Optional: Kategorie / Referenz";
      urlEl.placeholder = "Optional";
      if (!tagsEl.value.trim()) tagsEl.value = "notiz";
      if (!notesEl.value.trim()) {
        notesEl.value = "";
      }
    } else {
      titleEl.placeholder = "z. B. GitHub, Online-Banking, Amazon";
      userEl.placeholder = "name@example.com";
      urlEl.placeholder = "https://example.com";
    }
  }

  function triggerEmergencyKitPrint({ secretKey, recoveryCode, vaultPath, kdfSummary }) {
    $("print-sk").textContent = secretKey || "—";
    if (recoveryCode) {
      $("print-rec-box").style.display = "";
      $("print-rec").textContent = recoveryCode;
    } else {
      $("print-rec-box").style.display = "none";
      $("print-rec").textContent = "";
    }
    $("print-path").textContent = vaultPath || state.status?.vault_path || "—";
    $("print-kdf").textContent = kdfSummary || "Argon2id + HKDF-SHA256 + XChaCha20-Poly1305";
    $("print-date").textContent = new Date().toLocaleString(
      window.AegisI18n?.getLang() === "en" ? "en-US" : "de-DE"
    );

    const scrubPrintDom = () => {
      $("print-sk").textContent = "—";
      $("print-rec").textContent = "—";
    };
    window.addEventListener("afterprint", scrubPrintDom, { once: true });
    window.print();
    setTimeout(scrubPrintDom, 60000);
  }

  function openEntryDrawer(editingDetail = null) {
    $("entry-form-error").classList.add("hidden");
    const tplBar = $("entry-template-pills");
    if (editingDetail) {
      $("drawer-title").textContent = "Eintrag bearbeiten";
      tplBar?.classList.add("hidden");
      $("entry-id").value = editingDetail.id;
      $("entry-title").value = editingDetail.title;
      $("entry-username").value = editingDetail.username || "";
      $("entry-password").value = editingDetail.password || "";
      $("entry-url").value = editingDetail.url || "";
      $("entry-tags").value = (editingDetail.tags || []).join(", ");
      $("entry-totp").value = editingDetail.totp_secret || "";
      $("entry-notes").value = editingDetail.notes || "";
      $("entry-favorite").checked = Boolean(editingDetail.favorite);
    } else {
      $("drawer-title").textContent = "Neuer Eintrag";
      tplBar?.classList.remove("hidden");
      $("form-entry").reset();
      $("entry-id").value = "";
      applyEntryTemplate("login");
    }
    $("entry-password").type = "password";
    $("entry-totp").type = "password";
    $("drawer-backdrop").classList.remove("hidden");
    $("drawer-entry").classList.remove("hidden");
    $("entry-title").focus();
  }

  function closeEntryDrawer() {
    $("drawer-backdrop").classList.add("hidden");
    $("drawer-entry").classList.add("hidden");
    $("form-entry").reset();
  }

  function closeAllModals() {
    for (const id of [
      "modal-generator",
      "modal-audit",
      "modal-settings",
      "modal-topsecret",
      "modal-recover",
      "modal-delete",
    ]) {
      $(id)?.classList.add("hidden");
    }
    closeEntryDrawer();
  }

  async function refreshUsbDriveLists(customPath = null) {
    const drives = await invoke("list_usb_drives");
    const populate = (selectId) => {
      const sel = $(selectId);
      const prev = customPath || sel.value;
      const opts = [];
      for (const d of drives) {
        const tags = [];
        if (d.has_aegis_key) tags.push("Aegis-Key");
        if (d.has_portable_vault) tags.push("Portable");
        const suffix = tags.length > 0 ? ` [${tags.join(", ")}]` : "";
        const sizeInfo = d.free_gb && d.free_gb !== "—" ? ` · ${d.free_gb} frei` : "";
        opts.push(
          `<option value="${escapeHtml(d.root_path)}">${escapeHtml(d.root_path)} — ${escapeHtml(d.label)} (${escapeHtml(d.filesystem)}${sizeInfo})${suffix}</option>`
        );
      }
      if (customPath && !drives.some((d) => d.root_path === customPath)) {
        opts.unshift(
          `<option value="${escapeHtml(customPath)}">${escapeHtml(customPath)} (Manuell gewählt)</option>`
        );
      }
      if (opts.length === 0) {
        opts.push(`<option value="">Kein USB-Stick erkannt — bitte einstecken oder Ordner wählen...</option>`);
      }
      sel.innerHTML = opts.join("");
      if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
        sel.value = prev;
      }
    };
    populate("usb-drive-select");
    populate("portable-drive-select");
  }

  async function refreshGenerator() {
    const diceware = state.genMode === "diceware";
    const length = Number($("gen-length").value);
    const words = Number($("gen-words").value);
    let lowercase = $("gen-lower").checked;
    const uppercase = $("gen-upper").checked;
    const digits = $("gen-digits").checked;
    const symbols = $("gen-symbols").checked;
    if (!lowercase && !uppercase && !digits && !symbols) {
      lowercase = true;
      $("gen-lower").checked = true;
    }
    $("gen-length-val").textContent = String(length);
    $("gen-words-val").textContent = String(words);

    const res = await invoke("generate_secret", {
      diceware,
      length,
      words,
      lowercase,
      uppercase,
      digits,
      symbols,
    });
    state.genValue = res.value;
    $("gen-output").innerHTML = formatSyntaxPassword(res.value);
    const badge = $("gen-entropy-badge");
    badge.textContent = `${res.entropy_bits} Bit Entropie`;
    badge.className = res.entropy_bits >= 80 ? "pill-strength" : "pill-strength medium";
  }

  async function openAuditModal() {
    const rep = await invoke("run_audit", { maxAgeDays: 180 });
    $("audit-score-num").textContent = String(rep.security_score);
    const circ = 263.89;
    const ring = $("audit-score-ring");
    ring.style.strokeDashoffset = String(circ * (1 - rep.security_score / 100));
    ring.style.stroke =
      rep.security_score >= 85 ? "var(--success)" : rep.security_score >= 60 ? "var(--warning)" : "var(--danger)";

    $("audit-weak-count").textContent = rep.weak_entries.length;
    $("audit-dup-count").textContent = rep.duplicate_groups.length;
    $("audit-old-count").textContent = rep.old_entries.length;

    const list = $("audit-findings");
    const rows = [];
    for (const w of rep.weak_entries) {
      rows.push(`<div class="audit-row">
        <span><strong>${escapeHtml(w.title)}</strong> · Score ${w.score}/4 (${w.length} Zeichen)</span>
        <span class="audit-tag weak">SCHWACH</span>
      </div>`);
    }
    for (const g of rep.duplicate_groups) {
      rows.push(`<div class="audit-row">
        <span>Wiederverwendet: <strong>${escapeHtml(g.join(", "))}</strong></span>
        <span class="audit-tag dup">DOPPELT</span>
      </div>`);
    }
    for (const o of rep.old_entries) {
      rows.push(`<div class="audit-row">
        <span><strong>${escapeHtml(o.title)}</strong> · seit ${o.age_days} Tagen unverändert</span>
        <span class="audit-tag old">ALT</span>
      </div>`);
    }
    list.innerHTML =
      rows.length > 0
        ? rows.join("")
        : `<div class="audit-row" style="justify-content:center;color:#34d399;">✓ Alle ${rep.total_entries} Einträge haben das Offline-Sicherheitsaudit bestanden!</div>`;

    const hibpOut = $("audit-hibp-results");
    hibpOut.innerHTML = "";
    hibpOut.classList.add("hidden");

    $("modal-audit").classList.remove("hidden");
  }

  async function enterUnlockedView() {
    showView("view-main");
    await refreshStatus();
    await refreshEntries();
  }

  function handleLockedState(reason = null) {
    state.detail = null;
    state.entries = [];
    state.selectedId = null;
    state.revealPassword = false;
    closeAllModals();
    hideClipboardHud();
    $("unlock-pw").value = "";
    $("unlock-error").classList.add("hidden");
    showView("view-locked");
    $("unlock-pw").focus();
    if (reason) showToast(reason, "info");
  }

  // =========================================================================
  // Event Wiring
  // =========================================================================
  function bindEvents() {
    // DE / EN Language switcher (live across all views)
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      btn.addEventListener("click", () => {
        window.AegisI18n?.applyLang(btn.dataset.langBtn);
        if (state.status?.unlocked) {
          syncTopSecretUi(state.status);
        }
      });
    });

    // Password eye toggles
    document.querySelectorAll("[data-toggle-pw]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const input = $(btn.dataset.togglePw);
        input.type = input.type === "password" ? "text" : "password";
      });
    });

    // Onboarding: Live strength evaluation
    let evalTimeout = null;
    $("create-pw").addEventListener("input", () => {
      clearTimeout(evalTimeout);
      evalTimeout = setTimeout(async () => {
        const res = await invoke("evaluate_password", { password: $("create-pw").value });
        const bars = $("create-strength-bars");
        bars.dataset.level = res.length === 0 ? "0" : String(Math.max(1, res.score));
        const hint = $("create-strength-hint");
        hint.textContent = res.hint;
        hint.style.color = res.meets_policy ? "#34d399" : "var(--text-muted)";
      }, 90);
    });

    // Suggest 6-word EFF passphrase
    $("btn-suggest-pw").addEventListener("click", async () => {
      const phrase = await invoke("suggest_passphrase", { words: 6 });
      $("create-pw").value = phrase;
      $("create-pw-confirm").value = phrase;
      $("create-pw").type = "text";
      $("create-pw-confirm").type = "text";
      $("create-pw").dispatchEvent(new Event("input"));
    });

    // Create Vault Submit
    $("form-create").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = $("create-pw").value;
      const confirm = $("create-pw-confirm").value;
      const errEl = $("create-error");
      errEl.classList.add("hidden");

      if (pw !== confirm) {
        errEl.textContent = "Die beiden Passwörter stimmen nicht überein.";
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-create-submit");
      setButtonLoading(btn, true);
      try {
        const res = await invoke("create_vault", { masterPassword: pw });
        $("create-pw").value = "";
        $("create-pw-confirm").value = "";
        $("kit-kdf-info").textContent = res.kdf_summary;
        $("kit-secret-key").textContent = res.secret_key;
        if (res.recovery_code) {
          $("kit-recovery-wrap").classList.remove("hidden");
          $("kit-recovery-code").textContent = res.recovery_code;
        } else {
          $("kit-recovery-wrap").classList.add("hidden");
        }
        $("kit-ack").checked = false;
        $("btn-kit-continue").disabled = true;
        showView("view-backup");
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      } finally {
        setButtonLoading(btn, false);
      }
    });

    // Emergency Kit buttons (post-create)
    $("btn-copy-kit-sk").addEventListener("click", (e) =>
      copyWithAutoClear("Secret Key", $("kit-secret-key").textContent, e.currentTarget)
    );
    $("btn-copy-kit-rec").addEventListener("click", (e) =>
      copyWithAutoClear("Recovery-Code", $("kit-recovery-code").textContent, e.currentTarget)
    );
    $("btn-print-kit").addEventListener("click", () => {
      triggerEmergencyKitPrint({
        secretKey: $("kit-secret-key").textContent,
        recoveryCode: $("kit-recovery-code").textContent || null,
        vaultPath: state.status?.vault_path,
        kdfSummary: $("kit-kdf-info").textContent,
      });
    });
    $("kit-ack").addEventListener("change", () => {
      $("btn-kit-continue").disabled = !$("kit-ack").checked;
    });
    $("btn-kit-continue").addEventListener("click", async () => {
      $("kit-secret-key").textContent = "";
      $("kit-recovery-code").textContent = "";
      await enterUnlockedView();
      showToast("Willkommen in Aegis Vault!", "success");
    });

    // Lockscreen: One-Time Recovery Code Modal
    $("btn-open-recover").addEventListener("click", () => {
      $("form-recover").reset();
      $("rec-error").classList.add("hidden");
      $("modal-recover").classList.remove("hidden");
      $("rec-code").focus();
    });
    $("form-recover").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("rec-error");
      errEl.classList.add("hidden");
      const code = $("rec-code").value.trim();
      const npw = $("rec-new-pw").value;
      const conf = $("rec-confirm-pw").value;
      const sk = $("rec-sk-manual").value.trim() || null;

      if (npw !== conf) {
        errEl.textContent = "Die beiden neuen Passwörter stimmen nicht überein.";
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-recover-submit");
      btn.disabled = true;
      try {
        await invoke("recover_vault_with_code", {
          recoveryCode: code,
          newMasterPassword: npw,
          secretKeyManual: sk,
        });
        $("form-recover").reset();
        closeAllModals();
        await enterUnlockedView();
        showToast("Tresor erfolgreich mit Recovery-Code wiederhergestellt! Bitte in Einstellungen einen neuen Recovery-Code rotieren.", "success");
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    });

    // Unlock Vault Submit
    $("form-unlock").addEventListener("submit", async (e) => {
      e.preventDefault();
      const pw = $("unlock-pw").value;
      const sk = $("unlock-sk").value.trim() || null;
      const errEl = $("unlock-error");
      errEl.classList.add("hidden");

      const btn = $("btn-unlock-submit");
      setButtonLoading(btn, true);
      try {
        await invoke("unlock_vault", { masterPassword: pw, secretKeyManual: sk });
        $("unlock-pw").value = "";
        $("unlock-sk").value = "";
        await enterUnlockedView();
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
        $("unlock-pw").select();
      } finally {
        setButtonLoading(btn, false);
      }
    });

    // Navigation rail filters (delegated for dynamic tags)
    document.querySelector(".nav-scroll").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-filter]");
      if (!btn) return;
      state.filter = btn.dataset.filter;
      document.querySelectorAll(".nav-item[data-filter]").forEach((el) => {
        el.classList.toggle("active", el.dataset.filter === state.filter);
      });
      await refreshEntries();
    });

    // Search input
    $("search-input").addEventListener("input", async (e) => {
      state.search = e.target.value;
      await refreshEntries();
    });

    // Entry list click
    $("entry-list").addEventListener("click", async (e) => {
      const row = e.target.closest("[data-entry-id]");
      if (!row) return;
      state.selectedId = row.dataset.entryId;
      renderEntryList();
      await loadDetail(state.selectedId);
    });

    // Lock now
    $("btn-lock-now").addEventListener("click", async () => {
      await invoke("lock_vault");
      handleLockedState("Tresor gesperrt — alle Schlüssel aus dem RAM gelöscht.");
    });

    // Add / Edit / Delete
    $("btn-new-entry").addEventListener("click", () => openEntryDrawer(null));
    $("btn-empty-add").addEventListener("click", () => openEntryDrawer(null));
    $("btn-detail-edit").addEventListener("click", () => state.detail && openEntryDrawer(state.detail));
    $("btn-detail-fav").addEventListener("click", async () => {
      if (!state.detail) return;
      await invoke("toggle_favorite", { id: state.detail.id });
      await refreshStatus();
      await refreshEntries();
    });
    $("btn-detail-delete").addEventListener("click", () => {
      if (!state.detail) return;
      $("delete-confirm-text").textContent = `Möchtest du „${state.detail.title}“ wirklich entfernen?`;
      $("modal-delete").classList.remove("hidden");
    });
    $("btn-confirm-delete").addEventListener("click", async () => {
      if (!state.detail) return;
      await invoke("delete_entry", { id: state.detail.id });
      closeAllModals();
      await refreshStatus();
      await refreshEntries();
      showToast("Eintrag gelöscht (Backup in .bak erhalten).", "info");
    });

    // Quick Entry Templates in Add Drawer
    document.querySelectorAll("[data-entry-tpl]").forEach((btn) => {
      btn.addEventListener("click", () => applyEntryTemplate(btn.dataset.entryTpl));
    });

    // Inline password generator in Add/Edit drawer
    $("btn-inline-gen").addEventListener("click", async () => {
      const res = await invoke("generate_secret", {
        diceware: false,
        length: 24,
        words: 6,
        lowercase: true,
        uppercase: true,
        digits: true,
        symbols: true,
      });
      $("entry-password").value = res.value;
      $("entry-password").type = "text";
    });

    // Save entry form
    $("form-entry").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("entry-form-error");
      errEl.classList.add("hidden");
      const tags = $("entry-tags")
        .value.split(",")
        .map((t) => t.trim())
        .filter(Boolean);
      try {
        const newId = await invoke("save_entry", {
          input: {
            id: $("entry-id").value || null,
            title: $("entry-title").value,
            username: $("entry-username").value,
            password: $("entry-password").value,
            url: $("entry-url").value || null,
            notes: $("entry-notes").value || null,
            tags,
            totp_secret: $("entry-totp").value || null,
            favorite: $("entry-favorite").checked,
          },
        });
        state.selectedId = newId;
        closeEntryDrawer();
        await refreshStatus();
        await refreshEntries();
        showToast("Eintrag verschlüsselt gespeichert.", "success");
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      }
    });

    // Detail copy, open URL & reveal buttons
    $("btn-toggle-reveal").addEventListener("click", () => {
      state.revealPassword = !state.revealPassword;
      renderDetailPassword();
      if (state.showHistory) renderDetail();
    });
    $("btn-copy-user").addEventListener("click", (e) =>
      state.detail && copyWithAutoClear("Benutzername", state.detail.username, e.currentTarget)
    );
    $("btn-copy-pw").addEventListener("click", (e) =>
      state.detail && copyWithAutoClear("Passwort", state.detail.password, e.currentTarget)
    );
    $("btn-copy-totp").addEventListener("click", (e) =>
      state.detail?.totp && copyWithAutoClear("2FA-Code", state.detail.totp.code, e.currentTarget)
    );
    $("btn-copy-url").addEventListener("click", (e) =>
      state.detail?.url && copyWithAutoClear("Website", state.detail.url, e.currentTarget)
    );
    $("btn-open-url").addEventListener("click", async () => {
      if (!state.detail?.url) return;
      try {
        await invoke("open_entry_url", { url: state.detail.url });
      } catch (err) {
        showToast(String(err), "error");
      }
    });
    $("btn-toggle-history").addEventListener("click", () => {
      state.showHistory = !state.showHistory;
      renderDetail();
    });
    $("detail-history-list").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy-hist]");
      if (!btn || !state.detail) return;
      const item = state.detail.history[Number(btn.dataset.copyHist)];
      if (item) copyWithAutoClear("Altes Passwort", item.password, btn);
    });

    // Clipboard clear now
    $("btn-clip-clear-now").addEventListener("click", async () => {
      await invoke("clear_clipboard_now");
      hideClipboardHud();
      showToast("Zwischenablage geleert.", "info");
    });

    // Generator modal
    $("btn-open-generator").addEventListener("click", async () => {
      await refreshGenerator();
      $("modal-generator").classList.remove("hidden");
    });
    $("gen-mode-switch").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-gen-mode]");
      if (!btn) return;
      state.genMode = btn.dataset.genMode;
      $("gen-mode-switch").querySelectorAll(".seg-btn").forEach((b) => {
        b.classList.toggle("active", b.dataset.genMode === state.genMode);
      });
      $("gen-random-controls").classList.toggle("hidden", state.genMode !== "random");
      $("gen-diceware-controls").classList.toggle("hidden", state.genMode !== "diceware");
      await refreshGenerator();
    });
    for (const id of ["gen-length", "gen-words", "gen-lower", "gen-upper", "gen-digits", "gen-symbols"]) {
      $(id).addEventListener("input", refreshGenerator);
    }
    $("btn-gen-refresh").addEventListener("click", refreshGenerator);
    $("btn-gen-copy").addEventListener("click", (e) =>
      copyWithAutoClear("Generiertes Passwort", state.genValue, e.currentTarget)
    );

    // Audit modal & strictly Opt-In HIBP k-Anonymity Check
    $("btn-open-audit").addEventListener("click", openAuditModal);
    $("btn-run-hibp").addEventListener("click", async () => {
      const btn = $("btn-run-hibp");
      const out = $("audit-hibp-results");
      btn.disabled = true;
      const origText = btn.textContent;
      btn.textContent = "Prüfe...";
      out.classList.remove("hidden");
      out.innerHTML = `<div class="audit-row" style="justify-content:center;color:var(--text-muted);">Sende nur 5-Zeichen-SHA-1-Präfixe per TLS an Have I Been Pwned...</div>`;
      try {
        const findings = await invoke("run_breach_check");
        if (!findings || findings.length === 0) {
          out.innerHTML = `<div class="audit-row" style="justify-content:center;color:#34d399;">✓ 0 kompromittierte Passwörter in bekannten Datenlecks gefunden!</div>`;
        } else {
          out.innerHTML = findings
            .map(
              (f) => `<div class="audit-row clickable" data-jump-entry="${escapeHtml(f.id)}">
                <span><strong>${escapeHtml(f.title)}</strong> · ${Number(f.breach_count).toLocaleString("de-DE")}× in Datenlecks</span>
                <span class="audit-tag breach">GELEAKT</span>
              </div>`
            )
            .join("");
        }
      } catch (err) {
        out.innerHTML = `<div class="audit-row" style="justify-content:center;color:#fca5a5;">Breach-Check fehlgeschlagen: ${escapeHtml(err)}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });
    $("audit-hibp-results").addEventListener("click", async (e) => {
      const row = e.target.closest("[data-jump-entry]");
      if (!row) return;
      state.selectedId = row.dataset.jumpEntry;
      closeAllModals();
      renderEntryList();
      await loadDetail(state.selectedId);
    });

    // Settings modal
    $("btn-open-settings").addEventListener("click", async () => {
      await refreshStatus();
      $("cm-error").classList.add("hidden");
      $("rk-result").classList.add("hidden");
      $("modal-settings").classList.remove("hidden");
    });
    document.querySelectorAll("[data-settings-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.settingsTab;
        document.querySelectorAll("[data-settings-tab]").forEach((b) => {
          b.classList.toggle("active", b.dataset.settingsTab === target);
        });
        for (const t of ["general", "master", "backup"]) {
          $(`tab-${t}`).classList.toggle("hidden", t !== target);
        }
      });
    });
    $("select-autolock").addEventListener("change", async (e) => {
      await invoke("set_auto_lock_secs", { secs: Number(e.target.value) });
      await refreshStatus();
      showToast("Auto-Lock-Zeit gespeichert.", "success");
    });

    // Opt-In SHA-256 Verified In-App Updater
    let latestUpdateInfo = null;
    $("btn-check-update").addEventListener("click", async () => {
      const btn = $("btn-check-update");
      const box = $("update-status-box");
      const installRow = $("update-install-row");
      btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = "Prüfe...";
      box.className = "update-status";
      box.textContent = "Verbinde per TLS mit GitHub Releases (api.github.com)...";
      box.classList.remove("hidden");
      installRow.classList.add("hidden");
      latestUpdateInfo = null;

      try {
        const res = await invoke("check_for_updates");
        latestUpdateInfo = res;
        if (res.update_available) {
          box.className = "update-status";
          box.textContent = `Neue Version verfügbar: v${res.latest_version} (installiert: v${res.current_version})\nDatei: ${res.asset_name} · SHA-256-Prüfung aktiv`;
          installRow.classList.remove("hidden");
          $("btn-install-update").disabled = !(res.asset_url && res.sha256sums_url);
        } else {
          box.className = "update-status ok";
          box.textContent = `✓ Du nutzt bereits die neueste Version (v${res.current_version}).`;
        }
      } catch (err) {
        box.className = "update-status err";
        box.textContent = String(err);
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    $("btn-install-update").addEventListener("click", async () => {
      if (!latestUpdateInfo?.asset_url || !latestUpdateInfo?.sha256sums_url) {
        showToast("Keine gültige Update-URL gefunden.", "error");
        return;
      }
      const btn = $("btn-install-update");
      const box = $("update-status-box");
      btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = "Lade & prüfe SHA-256...";
      try {
        const res = await invoke("install_verified_update", {
          assetUrl: latestUpdateInfo.asset_url,
          sha256sumsUrl: latestUpdateInfo.sha256sums_url,
        });
        box.className = "update-status ok";
        box.textContent = `${res.message}\nSHA-256: ${res.verified_sha256}`;
        showToast("Update per SHA-256 verifiziert!", "success");
      } catch (err) {
        box.className = "update-status err";
        box.textContent = String(err);
        showToast(String(err), "error");
        btn.disabled = false;
        btn.textContent = orig;
      }
    });

    $("btn-open-release").addEventListener("click", async () => {
      if (!latestUpdateInfo?.release_url) return;
      try {
        await invoke("open_entry_url", { url: latestUpdateInfo.release_url });
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Change Master Password
    $("form-change-master").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("cm-error");
      errEl.classList.add("hidden");
      const cur = $("cm-current").value;
      const npw = $("cm-new").value;
      const conf = $("cm-confirm").value;
      if (npw !== conf) {
        errEl.textContent = "Die neuen Passwörter stimmen nicht überein.";
        errEl.classList.remove("hidden");
        return;
      }
      try {
        await invoke("change_master_password", { currentPassword: cur, newPassword: npw });
        $("form-change-master").reset();
        showToast("Master-Passwort geändert (ohne Neuverschlüsselung der Einträge).", "success");
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      }
    });

    // Rotate Vault Key
    $("btn-rotate-key").addEventListener("click", async () => {
      const pw = $("rk-pw").value;
      if (!pw) {
        showToast("Bitte Master-Passwort zur Bestätigung eingeben.", "error");
        return;
      }
      try {
        const res = await invoke("rotate_vault_key", { masterPassword: pw, newRecovery: true });
        $("rk-pw").value = "";
        await refreshStatus();
        if (res.recovery_code) {
          $("rk-result").textContent = `Neuer Recovery-Code (Gen #${res.key_generation}): ${res.recovery_code}`;
          $("rk-result").classList.remove("hidden");
        }
        showToast(`Vault-Key rotiert (Generation #${res.key_generation}).`, "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Print Emergency Kit from Settings (requires Master Password re-auth)
    $("btn-settings-print-kit").addEventListener("click", async () => {
      const pw = $("ek-pw").value;
      if (!pw) {
        showToast("Bitte Master-Passwort zur Bestätigung eingeben.", "error");
        return;
      }
      try {
        const kit = await invoke("get_emergency_kit", { masterPassword: pw });
        $("ek-pw").value = "";
        triggerEmergencyKitPrint({
          secretKey: kit.secret_key,
          recoveryCode: null,
          vaultPath: kit.vault_path,
          kdfSummary: kit.kdf_summary,
        });
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Export Encrypted Backup (Native File Dialog)
    $("btn-export-backup").addEventListener("click", async () => {
      const expPw = $("exp-pw").value;
      if (!expPw) {
        showToast("Bitte ein starkes Export-Passwort (mind. 14 Zeichen) eingeben.", "error");
        return;
      }
      if (!tauriDialog) {
        showToast("Dateidialog nicht verfügbar.", "error");
        return;
      }
      const outPath = await tauriDialog.save({
        defaultPath: "aegis-backup.aegis",
        filters: [{ name: "Aegis Vault Backup", extensions: ["aegis"] }],
      });
      if (!outPath) return;
      try {
        const keyPath = await invoke("export_encrypted_backup", {
          outputPath: outPath,
          exportPassword: expPw,
        });
        $("exp-pw").value = "";
        showToast(`Verschlüsseltes Backup + Key gespeichert (${keyPath}).`, "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Import Encrypted .aegis Backup (+ .key file)
    $("btn-import-encrypted").addEventListener("click", async () => {
      const expPw = $("imp-backup-pw").value;
      if (!expPw) {
        showToast("Bitte zuerst das Backup-Export-Passwort eingeben.", "error");
        return;
      }
      if (!tauriDialog) {
        showToast("Dateidialog nicht verfügbar.", "error");
        return;
      }
      const backupPath = await tauriDialog.open({
        title: "Verschlüsselte .aegis Backup-Datei auswählen",
        multiple: false,
        filters: [{ name: "Aegis Vault Backup", extensions: ["aegis"] }],
      });
      if (!backupPath || typeof backupPath !== "string") return;

      const keyPath = await tauriDialog.open({
        title: "Zugehörige .key Secret-Key-Datei auswählen",
        defaultPath: `${backupPath}.key`,
        multiple: false,
        filters: [{ name: "Aegis Secret Key", extensions: ["key"] }],
      });
      if (!keyPath || typeof keyPath !== "string") return;

      try {
        const count = await invoke("import_encrypted_backup", {
          backupPath,
          keyPath,
          exportPassword: expPw,
        });
        $("imp-backup-pw").value = "";
        await refreshStatus();
        await refreshEntries();
        showToast(`${count} Einträge aus verschlüsseltem Backup wiederhergestellt!`, "success");
      } catch (err) {
        showToast(`Backup-Import-Fehler: ${err}`, "error");
      }
    });

    // Import Chrome / Edge / Brave / Firefox / Bitwarden / KeePass CSV
    $("btn-import-csv").addEventListener("click", async () => {
      if (!tauriDialog) {
        showToast("Dateidialog nicht verfügbar.", "error");
        return;
      }
      const file = await tauriDialog.open({
        multiple: false,
        filters: [{ name: "CSV-Dateien", extensions: ["csv"] }],
      });
      if (!file || typeof file !== "string") return;
      try {
        const count = await invoke("import_csv_file", { inputPath: file, format: "auto" });
        await refreshStatus();
        await refreshEntries();
        showToast(`${count} Einträge erfolgreich importiert & verschlüsselt.`, "success");
      } catch (err) {
        showToast(`Import-Fehler: ${err}`, "error");
      }
    });

    // Emergency manual Secret Key fallback toggle on Lockscreen
    $("btn-toggle-manual-sk").addEventListener("click", () => {
      $("unlock-sk-group").classList.toggle("hidden");
      if (!$("unlock-sk-group").classList.contains("hidden")) {
        $("unlock-sk").focus();
      }
    });

    // Open USB & Top-Secret Suite modal
    $("btn-open-topsecret").addEventListener("click", async () => {
      $("portable-result").classList.add("hidden");
      $("duress-error").classList.add("hidden");
      await refreshStatus();
      await refreshUsbDriveLists();
      $("modal-topsecret").classList.remove("hidden");
    });

    // Offline Ed25519 Pro License Activation / Deactivation
    $("btn-activate-pro").addEventListener("click", async () => {
      const key = $("pro-key-input").value.trim();
      if (!key) {
        showToast("Bitte einen AEGIS-PRO-... Lizenzschlüssel eingeben.", "error");
        $("pro-key-input").focus();
        return;
      }
      try {
        const st = await invoke("activate_license", { licenseKey: key });
        $("pro-key-input").value = "";
        state.status = st;
        syncTopSecretUi(st);
        showToast("Aegis Vault Pro 100 % offline per Ed25519 aktiviert! Alle Top-Secret-Features sind freigeschaltet.", "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });
    $("btn-deactivate-pro").addEventListener("click", async () => {
      try {
        const st = await invoke("deactivate_license");
        state.status = st;
        syncTopSecretUi(st);
        showToast("Pro-Lizenz entfernt — Standard-Modus (Free) aktiv. Bestehende Tresore bleiben entsperrbar.", "info");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Top-Secret modal tabs
    document.querySelectorAll("[data-ts-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tsTab;
        document.querySelectorAll("[data-ts-tab]").forEach((b) =>
          b.classList.toggle("active", b === btn)
        );
        for (const t of ["usbkey", "portable", "shield", "duress"]) {
          $(`ts-tab-${t}`).classList.toggle("hidden", t !== target);
        }
      });
    });

    // Refresh USB drives & folder picker (for USB SSDs reporting DRIVE_FIXED)
    $("btn-refresh-usb").addEventListener("click", () => refreshUsbDriveLists());
    $("btn-refresh-portable-usb").addEventListener("click", () => refreshUsbDriveLists());
    const pickDriveFolder = async () => {
      if (!tauriDialog) {
        showToast("Ordnerdialog nicht verfügbar.", "error");
        return;
      }
      const dir = await tauriDialog.open({ directory: true, multiple: false });
      if (dir && typeof dir === "string") {
        await refreshUsbDriveLists(dir);
      }
    };
    $("btn-pick-usb-folder").addEventListener("click", pickDriveFolder);
    $("btn-pick-portable-folder").addEventListener("click", pickDriveFolder);

    // Provision Primary USB Hardware Key
    $("btn-provision-usb").addEventListener("click", async () => {
      const drivePath = $("usb-drive-select").value;
      if (!drivePath) {
        showToast("Bitte zuerst einen USB-Stick einstecken oder einen Ordner auswählen.", "error");
        return;
      }
      const label = $("usb-key-label").value.trim() || "Haupt-USB-Key";
      const removeLocal = $("usb-remove-local").checked;
      try {
        const res = await invoke("provision_usb_key", {
          drivePath,
          role: "primary",
          label,
          removeLocalKey: removeLocal,
        });
        await refreshStatus();
        await refreshUsbDriveLists(drivePath);
        const extra = res.local_key_removed
          ? " Lokale vault.key wurde sicher entfernt — ab sofort nur noch mit USB-Stick entsperrbar!"
          : " (Standard-Key bleibt lokal erhalten.)";
        showToast(`USB-Hardware-Key verifiziert (${res.key_file_path}).${extra}`, "success");
      } catch (err) {
        handleProAwareError(err, "USB-Key-Fehler: ");
      }
    });

    // Clone Backup USB Key
    $("btn-clone-backup-usb").addEventListener("click", async () => {
      const drivePath = $("usb-drive-select").value;
      if (!drivePath) {
        showToast("Bitte einen zweiten USB-Stick als Ersatz-Key auswählen.", "error");
        return;
      }
      const label = $("usb-key-label").value.trim() || "Backup-USB-Key";
      try {
        const res = await invoke("provision_usb_key", {
          drivePath,
          role: "backup",
          label,
          removeLocalKey: false,
        });
        await refreshStatus();
        await refreshUsbDriveLists(drivePath);
        showToast(`Backup-USB-Key erfolgreich geklont & verifiziert (${res.key_file_path}).`, "success");
      } catch (err) {
        handleProAwareError(err, "Backup-USB-Fehler: ");
      }
    });

    // Restore Standard Mode (write local vault.key back — Zero-Lockout: always Free)
    $("btn-restore-standard").addEventListener("click", async () => {
      try {
        await invoke("restore_local_key_from_usb");
        await refreshStatus();
        showToast("Standard-Modus wiederhergestellt — lokaler Secret Key ist wieder auf dem PC.", "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Dead-Man's Switch live toggle
    $("toggle-dead-mans-switch").addEventListener("change", async (e) => {
      const targetChecked = e.target.checked;
      try {
        await invoke("set_dead_mans_switch", { enabled: targetChecked });
        await refreshStatus();
        showToast(
          targetChecked
            ? "Dead-Man's Switch aktiv — USB-Abzug sperrt Tresor & RAM in < 1 Sekunde."
            : "Dead-Man's Switch deaktiviert.",
          "info"
        );
      } catch (err) {
        e.target.checked = !targetChecked;
        handleProAwareError(err);
      }
    });

    // Create Zero-Footprint Portable Top-Secret USB
    $("btn-create-portable").addEventListener("click", async () => {
      const drivePath = $("portable-drive-select").value;
      if (!drivePath) {
        showToast("Bitte zuerst einen Ziel-USB-Stick auswählen.", "error");
        return;
      }
      const resEl = $("portable-result");
      resEl.classList.add("hidden");
      try {
        const outDir = await invoke("create_portable_usb", { drivePath });
        await refreshUsbDriveLists(drivePath);
        resEl.textContent = `✓ Portable Top-Secret-USB fertig: ${outDir} — einfach AegisVault.exe direkt vom Stick starten!`;
        resEl.classList.remove("hidden");
        showToast("Portabler Top-Secret-USB erfolgreich erstellt & verifiziert!", "success");
      } catch (err) {
        handleProAwareError(err, "Portable-USB-Fehler: ");
      }
    });

    // Windows Privacy Shield (Anti-Screenshot) live toggle
    $("toggle-privacy-shield").addEventListener("change", async (e) => {
      const targetChecked = e.target.checked;
      try {
        await invoke("set_privacy_shield", { enabled: targetChecked });
        await refreshStatus();
        showToast(
          targetChecked
            ? "Privacy Shield AKTIV — Screenshots & Screen-Recording blockiert."
            : "Privacy Shield deaktiviert — Fenster ist wieder auf Screenshots sichtbar.",
          "info"
        );
      } catch (err) {
        e.target.checked = !targetChecked;
        handleProAwareError(err);
      }
    });

    // Suggest passphrase for Duress (Tarn-Tresor)
    $("btn-suggest-duress").addEventListener("click", async () => {
      const phrase = await invoke("suggest_passphrase", { words: 6 });
      $("duress-new-pw").value = phrase;
      $("duress-confirm-pw").value = phrase;
      $("duress-new-pw").type = "text";
      $("duress-confirm-pw").type = "text";
    });

    // Configure Duress (Tarn-Tresor) Vault
    $("form-duress").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("duress-error");
      errEl.classList.add("hidden");
      const cur = $("duress-current-pw").value;
      const dpw = $("duress-new-pw").value;
      const conf = $("duress-confirm-pw").value;
      const populateDecoys = $("duress-populate-decoys").checked;

      if (dpw !== conf) {
        errEl.textContent = "Die beiden Tarn-Passwörter stimmen nicht überein.";
        errEl.classList.remove("hidden");
        return;
      }
      const btn = $("btn-save-duress");
      btn.disabled = true;
      try {
        await invoke("configure_duress_vault", {
          currentPassword: cur,
          duressPassword: dpw,
          populateDecoys,
        });
        $("form-duress").reset();
        $("duress-populate-decoys").checked = true;
        await refreshStatus();
        showToast("Tarn-Tresor (Duress-Slot) erfolgreich verschlüsselt eingerichtet!", "success");
      } catch (err) {
        const msg = String(err);
        if (msg.includes("PRO_REQUIRED:")) {
          handleProAwareError(err);
        } else {
          errEl.textContent = msg;
          errEl.classList.remove("hidden");
        }
      } finally {
        btn.disabled = false;
      }
    });

    // Remove Duress Vault (overwrite with CSPRNG chaff — Zero-Lockout: always Free)
    $("btn-remove-duress").addEventListener("click", async () => {
      try {
        await invoke("remove_duress_vault");
        await refreshStatus();
        showToast("Tarn-Tresor spurlos entfernt und mit CSPRNG-Zufallsdaten überschrieben.", "info");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Close modals / drawers
    document.querySelectorAll("[data-close-drawer]").forEach((b) => b.addEventListener("click", closeEntryDrawer));
    $("drawer-backdrop").addEventListener("click", closeEntryDrawer);
    document.querySelectorAll("[data-close-modal]").forEach((b) => b.addEventListener("click", closeAllModals));
    document.querySelectorAll(".modal-overlay").forEach((ov) => {
      ov.addEventListener("click", (e) => {
        if (e.target === ov) closeAllModals();
      });
    });

    // Global keyboard shortcuts & activity tracking
    let lastTouch = 0;
    const reportActivity = () => {
      const now = Date.now();
      if (state.status?.unlocked && now - lastTouch > 3000) {
        lastTouch = now;
        invoke("touch_activity").catch(() => {});
      }
    };
    window.addEventListener("pointerdown", reportActivity, { passive: true });
    window.addEventListener("keydown", async (e) => {
      reportActivity();
      if (e.key === "Escape") {
        closeAllModals();
        return;
      }
      if (!state.status?.unlocked) return;
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        $("search-input").focus();
        $("search-input").select();
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "n") {
        e.preventDefault();
        openEntryDrawer(null);
      } else if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "l") {
        e.preventDefault();
        await invoke("lock_vault");
        handleLockedState("Tresor per Strg+L gesperrt.");
      }
    });
  }

  // =========================================================================
  // 1-Second Ticker (Auto-Lock Countdown + Live RFC 6238 TOTP)
  // =========================================================================
  setInterval(async () => {
    if (!state.status?.unlocked) return;
    try {
      const st = await invoke("get_status");
      state.status = st;
      if (!st.unlocked) {
        handleLockedState("Automatisch nach Inaktivität gesperrt.");
        return;
      }
      $("auto-lock-timer").textContent = formatTimer(st.remaining_lock_secs);

      if (state.detail?.has_totp) {
        const totp = await invoke("get_totp", { id: state.detail.id });
        if (totp) {
          state.detail.totp = totp;
          updateTotpWidget(totp.code, totp.remaining_secs);
        }
      }
    } catch {
      // Ignore transient errors during lock transition
    }
  }, 1000);

  // =========================================================================
  // Boot
  // =========================================================================
  async function boot() {
    window.AegisI18n?.applyLang(window.AegisI18n.getLang());
    bindEvents();

    if (tauriEvent) {
      tauriEvent.listen("vault-auto-locked", () => {
        handleLockedState("Automatisch nach Inaktivität gesperrt — Schlüssel gezeroized.");
      });
      tauriEvent.listen("vault-usb-pulled", async () => {
        handleLockedState("Dead-Man's Switch ausgelöst — USB-Key entfernt, Tresor & RAM sofort gesperrt!");
        await refreshStatus();
      });
      tauriEvent.listen("usb-key-status", (ev) => {
        if (state.status && !state.status.unlocked) {
          state.status.usb_detected = ev.payload || null;
          updateLockUsbPill(state.status, ev.payload || null);
        }
      });
    }

    const st = await refreshStatus();
    if (!st.vault_exists) {
      showView("view-create");
      $("create-pw").focus();
    } else if (st.unlocked) {
      await enterUnlockedView();
    } else {
      showView("view-locked");
      $("unlock-pw").focus();
    }
  }

  window.addEventListener("DOMContentLoaded", boot);
})();
