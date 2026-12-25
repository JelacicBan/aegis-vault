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

  const t = (key, vars = null) =>
    window.AegisI18n ? window.AegisI18n.t(key, vars) : key;

  const locale = () =>
    window.AegisI18n ? window.AegisI18n.locale() : "de-DE";

  // =========================================================================
  // Application State
  // =========================================================================
  const state = {
    status: null,
    createdVaultPath: null,
    filter: "all",        // "all" | "favorites" | "totp" | "tag:<name>"
    search: "",
    entries: [],
    selectedId: null,
    detail: null,
    attachments: [],
    shamirShares: [],
    revealPassword: false,
    showHistory: false,
    genMode: "random",
    genValue: "",
    lastEval: null,
    latestUpdateInfo: null,
    clipTimer: null,
    clipEndTime: 0,
    clipDurationMs: 15000,
    clipLabel: "Password",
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
      return new Date(unixSecs * 1000).toLocaleString(locale(), {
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
    state.toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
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

  function renderCreateStrengthHint(res) {
    const bars = $("create-strength-bars");
    const hint = $("create-strength-hint");
    if (!res) {
      bars.dataset.level = "0";
      hint.textContent = t("create.hintDefault");
      hint.style.color = "var(--text-muted)";
      return;
    }
    bars.dataset.level = res.length === 0 ? "0" : String(Math.max(1, res.score));
    let msg;
    if (res.length === 0) {
      msg = t("create.hintEmpty");
    } else if (res.meets_policy) {
      msg = t("create.hintStrong");
    } else if (res.length < 14) {
      msg = t("create.hintNeedChars", { n: 14 - res.length });
    } else if (res.score === 3) {
      msg = t("create.hintAlmost");
    } else {
      msg = t("create.hintWeak");
    }
    hint.textContent = msg;
    hint.style.color = res.meets_policy ? "#34d399" : "var(--text-muted)";
  }

  function updateListHeading() {
    const tag = state.filter.startsWith("tag:") ? state.filter.slice(4) : null;
    if (tag) {
      $("list-heading").textContent = t("list.tagHeading", { tag });
    } else if (state.filter === "favorites") {
      $("list-heading").textContent = t("nav.favorites");
    } else if (state.filter === "totp") {
      $("list-heading").textContent = t("nav.totp");
    } else {
      $("list-heading").textContent = t("nav.all");
    }
  }

  function refreshLocalizedDynamicUi() {
    if (state.status) {
      updateLockUsbPill(state.status);
      if (state.status.unlocked) {
        syncTopSecretUi(state.status);
        updateListHeading();
        renderEntryList();
        if (state.detail) renderDetail();
      }
    }
    if (state.lastEval) {
      renderCreateStrengthHint(state.lastEval);
    }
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
        triggerBtn.textContent = t("btn.copied");
        triggerBtn.classList.add("copied");
        setTimeout(() => {
          triggerBtn.textContent = orig;
          triggerBtn.classList.remove("copied");
        }, 1600);
      }
    } catch (err) {
      showToast(t("clip.err", { err }), "error");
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
    $("clip-hud-text").textContent = t("clip.copied", { label: state.clipLabel, secs });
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
      txt.textContent = t("locked.usbPortable");
      skGroup.classList.add("hidden");
      manualBtn.classList.add("hidden");
      return;
    }

    if (detected) {
      pill.className = "usb-status-pill";
      txt.textContent = t("locked.usbConnected", {
        drive: detected.drive_root,
        label: detected.label,
      });
      skGroup.classList.add("hidden");
      manualBtn.classList.add("hidden");
    } else if (st.usb_required || !st.key_exists) {
      pill.className = "usb-status-pill waiting";
      txt.textContent = t("locked.usbWaiting");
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
        : t("set.editionFree");
    }
    const proCard = $("pro-license-card");
    const proPill = $("pro-status-pill");
    if (proCard && proPill) {
      proCard.classList.toggle("pro-unlocked", isPro);
      proPill.textContent = isPro ? t("pro.activeBadge") : t("pro.freeBadge");
      proPill.className = isPro ? "pill-badge active" : "pill-badge";
      $("pro-activate-row")?.classList.toggle("hidden", isPro);
      $("pro-active-row")?.classList.toggle("hidden", !isPro);
      if (isPro && $("pro-key-meta")) {
        $("pro-key-meta").textContent = `Tier: ${tierLabel} · Key ID: ${st.license_id || "—"} · Ed25519 Offline`;
      }
    }

    const tsDot = $("nav-ts-dot");
    tsDot.classList.toggle("off", !st.privacy_shield && !st.usb_active && !st.portable_mode);
    tsDot.title = st.privacy_shield ? t("ts.summaryShield") : "Privacy Shield OFF";

    $("toggle-privacy-shield").checked = !!st.privacy_shield;
    $("toggle-dead-mans-switch").checked = !!st.dead_mans_switch;
    if ($("select-panic-wipe")) {
      $("select-panic-wipe").value = String(st.panic_wipe_attempts || 0);
    }

    const usbPill = $("ts-usb-mode-pill");
    if (st.portable_mode) {
      usbPill.textContent = t("ts.modePortable");
      usbPill.className = "pill-badge cyan";
    } else if (st.usb_required) {
      usbPill.textContent = t("ts.modeUsb2fa");
      usbPill.className = "pill-badge active";
    } else if (st.usb_active) {
      usbPill.textContent = t("ts.modeUsbActive", { drive: st.usb_active.drive_root });
      usbPill.className = "pill-badge active";
    } else {
      usbPill.textContent = t("ts.modeStandard");
      usbPill.className = "pill-badge";
    }

    $("btn-restore-standard").classList.toggle("hidden", (!st.usb_required && st.key_exists) || st.portable_mode);
    $("usb-remove-local-wrap").classList.toggle("hidden", st.portable_mode);

    const duressPill = $("ts-duress-pill");
    if (st.duress_configured) {
      duressPill.textContent = t("ts.duressActive");
      duressPill.className = "pill-badge active";
      $("btn-remove-duress").classList.remove("hidden");
    } else {
      duressPill.textContent = t("ts.duressOff");
      duressPill.className = "pill-badge";
      $("btn-remove-duress").classList.add("hidden");
    }

    const parts = [];
    if (st.portable_mode) parts.push(t("ts.modePortable"));
    else if (st.usb_required) parts.push(t("ts.modeUsb2fa"));
    else parts.push(t("ts.modeStandard"));
    parts.push(isPro ? t("ts.summaryPro", { tier: tierLabel }) : t("ts.summaryFree"));
    if (st.privacy_shield) parts.push(t("ts.summaryShield"));
    if (st.dead_mans_switch && (st.usb_active || st.portable_mode)) parts.push(t("ts.summaryDms"));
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
      $("info-key-gen").textContent = `#${st.key_generation}`;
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
      .map((tg) => {
        const key = `tag:${tg.name}`;
        const active = state.filter === key ? "active" : "";
        return `<button class="nav-item ${active}" data-filter="${escapeHtml(key)}">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20.59 13.41l-7.17 7.17a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>
          <span>${escapeHtml(tg.name)}</span>
          <span class="nav-count">${tg.count}</span>
        </button>`;
      })
      .join("");
  }

  async function refreshEntries() {
    const favoritesOnly = state.filter === "favorites";
    const totpOnly = state.filter === "totp";
    const tag = state.filter.startsWith("tag:") ? state.filter.slice(4) : null;

    updateListHeading();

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
      container.innerHTML = `<div style="padding:28px 14px;text-align:center;color:var(--text-muted);font-size:13px;">${escapeHtml(t("list.empty"))}</div>`;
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
            <div class="entry-row-sub">${escapeHtml(e.username || e.url || t("list.noUser"))}</div>
          </div>
        </div>`;
      })
      .join("");
  }

  function formatBytes(bytes) {
    if (!bytes || bytes < 1024) return `${bytes || 0} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MiB`;
  }

  function renderAttachments() {
    const list = $("detail-attachments-list");
    if (!list) return;
    if (!state.attachments || state.attachments.length === 0) {
      list.innerHTML = `<div class="muted small" style="padding:4px 2px;">${escapeHtml(t("doc.empty"))}</div>`;
      return;
    }
    list.innerHTML = state.attachments
      .map(
        (doc) => `<div class="doc-item">
          <div class="doc-item-meta">
            <span class="doc-item-name">${escapeHtml(doc.filename)}</span>
            <span class="doc-item-sub">${escapeHtml(formatBytes(doc.size_bytes))} · ${escapeHtml(formatTimestamp(doc.added_at))}</span>
          </div>
          <div class="row-btns">
            <button type="button" class="btn-secondary btn-sm" data-export-doc="${escapeHtml(doc.doc_id)}" data-doc-name="${escapeHtml(doc.filename)}">${escapeHtml(t("doc.exportBtn"))}</button>
            <button type="button" class="btn-danger-ghost btn-sm" data-delete-doc="${escapeHtml(doc.doc_id)}">${escapeHtml(t("doc.deleteBtn"))}</button>
          </div>
        </div>`
      )
      .join("");
  }

  async function refreshAttachments(entryId) {
    try {
      state.attachments = await invoke("list_entry_attachments", { entryId });
    } catch {
      state.attachments = [];
    }
    renderAttachments();
  }

  async function loadDetail(id) {
    const detail = await invoke("get_entry", { id });
    state.detail = detail;
    state.revealPassword = false;
    state.showHistory = false;
    state.attachments = [];
    renderDetail();
    await refreshAttachments(id);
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
    $("detail-url-sub").textContent = d.url || d.username || t("detail.localEntry");
    $("btn-detail-fav").classList.toggle("is-fav", d.favorite);

    $("detail-username").textContent = d.username || "—";
    $("btn-copy-user").classList.toggle("hidden", !d.username);

    renderDetailPassword();

    if (d.has_totp && d.totp) {
      $("detail-totp-block").classList.remove("hidden");
      updateTotpWidget(d.totp.code, d.totp.remaining_secs);
    } else {
      $("detail-totp-block").classList.add("hidden");
    }

    if (d.url) {
      $("detail-url-block").classList.remove("hidden");
      $("detail-url").textContent = d.url;
    } else {
      $("detail-url-block").classList.add("hidden");
    }

    const hasTags = d.tags && d.tags.length > 0;
    const hasNotes = Boolean(d.notes);
    $("detail-extra-card").classList.toggle("hidden", !hasTags && !hasNotes);
    $("detail-tags-block").classList.toggle("hidden", !hasTags);
    $("detail-notes-block").classList.toggle("hidden", !hasNotes);
    if (hasTags) {
      $("detail-tags").innerHTML = d.tags
        .map((tg) => `<span class="tag-chip">#${escapeHtml(tg)}</span>`)
        .join("");
    }
    if (hasNotes) {
      $("detail-notes").textContent = d.notes;
    }

    renderAttachments();

    if (d.history && d.history.length > 0) {
      $("detail-history-card").classList.remove("hidden");
      $("detail-history-label").textContent = t("detail.histLabel", { n: d.history.length });
      $("btn-toggle-history").textContent = state.showHistory ? t("btn.hideHist") : t("btn.showHist");
      $("detail-history-list").classList.toggle("hidden", !state.showHistory);
      if (state.showHistory) {
        $("detail-history-list").innerHTML = d.history
          .map(
            (h, idx) => `<div class="history-item">
              <span class="mono-pw">${state.revealPassword ? formatSyntaxPassword(h.password) : "••••••••••••"}</span>
              <span class="muted small">${formatTimestamp(h.changed_at)}</span>
              <button type="button" class="btn-copy btn-sm" data-copy-hist="${idx}">${escapeHtml(t("btn.copy"))}</button>
            </div>`
          )
          .join("");
      }
    } else {
      $("detail-history-card").classList.add("hidden");
    }

    $("detail-created").textContent = t("detail.created", { date: formatTimestamp(d.created_at) });
    $("detail-updated").textContent = t("detail.updated", { date: formatTimestamp(d.updated_at) });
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
    $("btn-toggle-reveal").textContent = state.revealPassword ? t("btn.hide") : t("btn.show");

    const pill = $("detail-pw-strength");
    if (d.password_score >= 4) {
      pill.textContent = t("strength.strong");
      pill.className = "pill-strength";
    } else if (d.password_score === 3) {
      pill.textContent = t("strength.good");
      pill.className = "pill-strength medium";
    } else {
      pill.textContent = t("strength.weak", { score: d.password_score });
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
    if ($("entry-id").value) return;
    const titleEl = $("entry-title");
    const userEl = $("entry-username");
    const urlEl = $("entry-url");
    const tagsEl = $("entry-tags");
    const notesEl = $("entry-notes");

    if (tpl === "crypto") {
      titleEl.placeholder = t("tpl.cryptoTitlePh");
      userEl.placeholder = t("tpl.cryptoUserPh");
      urlEl.placeholder = t("tpl.cryptoUrlPh");
      if (!tagsEl.value.trim()) tagsEl.value = "crypto-seed";
      if (!notesEl.value.trim()) notesEl.value = t("tpl.cryptoNotes");
    } else if (tpl === "card") {
      titleEl.placeholder = t("tpl.cardTitlePh");
      userEl.placeholder = t("tpl.cardUserPh");
      urlEl.placeholder = t("tpl.cardUrlPh");
      if (!tagsEl.value.trim()) tagsEl.value = "finance, card";
      if (!notesEl.value.trim()) notesEl.value = t("tpl.cardNotes");
    } else if (tpl === "note") {
      titleEl.placeholder = t("tpl.noteTitlePh");
      userEl.placeholder = t("tpl.noteUserPh");
      urlEl.placeholder = t("tpl.noteUrlPh");
      if (!tagsEl.value.trim()) tagsEl.value = "note";
    } else {
      titleEl.placeholder = t("field.titlePh");
      userEl.placeholder = t("field.userPh");
      urlEl.placeholder = t("field.urlPh");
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
    $("print-path").textContent = vaultPath || state.createdVaultPath || state.status?.vault_path || "—";
    $("print-kdf").textContent = kdfSummary || "Argon2id + HKDF-SHA256 + XChaCha20-Poly1305";
    $("print-date").textContent = new Date().toLocaleString(locale());

    const scrubPrintDom = () => {
      $("print-sk").textContent = "—";
      $("print-rec").textContent = "—";
    };
    window.addEventListener("afterprint", scrubPrintDom, { once: true });
    window.print();
    setTimeout(scrubPrintDom, 60000);
  }

  function triggerShamirPrint(shares) {
    if (!shares || shares.length === 0) return;
    const sheet = $("print-shamir-sheet");
    const printedAt = new Date().toLocaleString(locale());
    const vaultPath = state.status?.vault_path || "—";
    sheet.innerHTML = shares
      .map(
        (sh) => `<div class="shamir-cert-page">
          <h1>${escapeHtml(t("shamir.printPageTitle", { idx: sh.index, total: sh.total }))}</h1>
          <p class="print-sub">${escapeHtml(t("shamir.printPageSub", { threshold: sh.threshold }))}</p>
          <div class="print-box">
            <div class="print-lbl">${escapeHtml(t("shamir.shareLabel", { idx: sh.index, total: sh.total, threshold: sh.threshold }))}</div>
            <div class="print-code">${escapeHtml(sh.formatted)}</div>
          </div>
          <div class="print-box">
            <div class="print-lbl">${escapeHtml(t("shamir.printHolder"))}</div>
            <div class="print-handwrite"></div>
          </div>
          <div class="print-meta">
            <div><strong>${escapeHtml(t("print.pathLbl"))}</strong> ${escapeHtml(vaultPath)}</div>
            <div><strong>${escapeHtml(t("print.kdfLbl"))}</strong> Shamir GF(256) · ${sh.threshold}-of-${sh.total} · SHA-256 Checksum</div>
            <div><strong>${escapeHtml(t("print.dateLbl"))}</strong> ${escapeHtml(printedAt)}</div>
          </div>
        </div>`
      )
      .join("");

    document.body.classList.add("print-mode-shamir");
    const scrubShamirPrint = () => {
      document.body.classList.remove("print-mode-shamir");
      sheet.innerHTML = "";
    };
    window.addEventListener("afterprint", scrubShamirPrint, { once: true });
    window.print();
    setTimeout(scrubShamirPrint, 60000);
  }

  function openEntryDrawer(editingDetail = null) {
    $("entry-form-error").classList.add("hidden");
    const tplBar = $("entry-template-pills");
    if (editingDetail) {
      $("drawer-title").textContent = t("drawer.edit");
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
      $("drawer-title").textContent = t("drawer.new");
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
      "modal-shamir-recover",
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
        const sizeInfo = d.free_gb && d.free_gb !== "—" ? ` · ${d.free_gb}` : "";
        opts.push(
          `<option value="${escapeHtml(d.root_path)}">${escapeHtml(d.root_path)} — ${escapeHtml(d.label)} (${escapeHtml(d.filesystem)}${sizeInfo})${suffix}</option>`
        );
      }
      if (customPath && !drives.some((d) => d.root_path === customPath)) {
        opts.unshift(
          `<option value="${escapeHtml(customPath)}">${escapeHtml(t("ts.manualDirOpt", { path: customPath }))}</option>`
        );
      }
      if (opts.length === 0) {
        opts.push(`<option value="">${escapeHtml(t("ts.noDriveOpt"))}</option>`);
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
    badge.textContent = t("gen.entropy", { bits: res.entropy_bits });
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
      rows.push(`<div class="audit-row clickable" data-jump-entry="${escapeHtml(w.id)}">
        <span><strong>${escapeHtml(w.title)}</strong> · ${escapeHtml(t("audit.rowWeak", { score: w.score, len: w.length }))}</span>
        <span class="audit-tag weak">${escapeHtml(t("audit.tagWeak"))}</span>
      </div>`);
    }
    for (const g of rep.duplicate_groups) {
      rows.push(`<div class="audit-row">
        <span>${escapeHtml(t("audit.rowDup"))} <strong>${escapeHtml(g.join(", "))}</strong></span>
        <span class="audit-tag dup">${escapeHtml(t("audit.tagDup"))}</span>
      </div>`);
    }
    for (const o of rep.old_entries) {
      rows.push(`<div class="audit-row clickable" data-jump-entry="${escapeHtml(o.id)}">
        <span><strong>${escapeHtml(o.title)}</strong> · ${escapeHtml(t("audit.rowOld", { days: o.age_days }))}</span>
        <span class="audit-tag old">${escapeHtml(t("audit.tagOld"))}</span>
      </div>`);
    }
    list.innerHTML =
      rows.length > 0
        ? rows.join("")
        : `<div class="audit-row" style="justify-content:center;color:#34d399;">${escapeHtml(t("audit.allGood", { n: rep.total_entries }))}</div>`;

    const hibpOut = $("audit-hibp-results");
    hibpOut.innerHTML = "";
    hibpOut.classList.add("hidden");

    $("modal-audit").classList.remove("hidden");
  }

  async function jumpToEntryFromAudit(entryId) {
    if (!entryId) return;
    state.filter = "all";
    state.search = "";
    $("search-input").value = "";
    document.querySelectorAll(".nav-item[data-filter]").forEach((el) => {
      el.classList.toggle("active", el.dataset.filter === "all");
    });
    state.selectedId = entryId;
    closeAllModals();
    await refreshEntries();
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
    // DE / EN Language switcher (persisted in localStorage + live dynamic refresh)
    document.querySelectorAll("[data-lang-btn]").forEach((btn) => {
      btn.addEventListener("click", () => {
        window.AegisI18n?.applyLang(btn.dataset.langBtn, true);
        refreshLocalizedDynamicUi();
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
        state.lastEval = res;
        renderCreateStrengthHint(res);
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
        errEl.textContent = t("create.errMismatch");
        errEl.classList.remove("hidden");
        return;
      }

      const btn = $("btn-create-submit");
      setButtonLoading(btn, true);
      try {
        const res = await invoke("create_vault", { masterPassword: pw });
        state.createdVaultPath = res.vault_path;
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
      copyWithAutoClear("Recovery Code", $("kit-recovery-code").textContent, e.currentTarget)
    );
    $("btn-print-kit").addEventListener("click", () => {
      triggerEmergencyKitPrint({
        secretKey: $("kit-secret-key").textContent,
        recoveryCode: $("kit-recovery-code").textContent || null,
        vaultPath: state.createdVaultPath || state.status?.vault_path,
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
      showToast(t("toast.welcome"), "success");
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
        errEl.textContent = t("create.errMismatch");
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
        showToast(t("toast.recovered"), "success");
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
        await refreshStatus().catch(() => {});
        $("unlock-pw").select();
      } finally {
        setButtonLoading(btn, false);
      }
    });

    // Navigation rail filters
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
      handleLockedState(t("toast.locked"));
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
      $("delete-confirm-text").textContent = t("del.confirm", { title: state.detail.title });
      $("modal-delete").classList.remove("hidden");
    });
    $("btn-confirm-delete").addEventListener("click", async () => {
      if (!state.detail) return;
      await invoke("delete_entry", { id: state.detail.id });
      closeAllModals();
      await refreshStatus();
      await refreshEntries();
      showToast(t("toast.entryDeleted"), "info");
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
        .map((tg) => tg.trim())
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
        showToast(t("toast.entrySaved"), "success");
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
      state.detail && copyWithAutoClear(t("clip.lblUser"), state.detail.username, e.currentTarget)
    );
    $("btn-copy-pw").addEventListener("click", (e) =>
      state.detail && copyWithAutoClear(t("clip.lblPw"), state.detail.password, e.currentTarget)
    );
    $("btn-copy-totp").addEventListener("click", (e) =>
      state.detail?.totp && copyWithAutoClear(t("clip.lblTotp"), state.detail.totp.code, e.currentTarget)
    );
    $("btn-copy-url").addEventListener("click", (e) =>
      state.detail?.url && copyWithAutoClear(t("clip.lblUrl"), state.detail.url, e.currentTarget)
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
      if (item) copyWithAutoClear(t("clip.lblOldPw"), item.password, btn);
    });

    // Clipboard clear now
    $("btn-clip-clear-now").addEventListener("click", async () => {
      await invoke("clear_clipboard_now");
      hideClipboardHud();
      showToast(t("clip.cleared"), "info");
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
      copyWithAutoClear(t("clip.lblGen"), state.genValue, e.currentTarget)
    );

    // Audit modal (clickable findings + strictly Opt-In HIBP check)
    $("btn-open-audit").addEventListener("click", openAuditModal);
    $("audit-findings").addEventListener("click", async (e) => {
      const row = e.target.closest("[data-jump-entry]");
      if (row) await jumpToEntryFromAudit(row.dataset.jumpEntry);
    });
    $("btn-run-hibp").addEventListener("click", async () => {
      const btn = $("btn-run-hibp");
      const out = $("audit-hibp-results");
      btn.disabled = true;
      btn.textContent = t("audit.hibpChecking");
      out.classList.remove("hidden");
      out.innerHTML = `<div class="audit-row" style="justify-content:center;color:var(--text-muted);">${escapeHtml(t("audit.hibpLoading"))}</div>`;
      try {
        const findings = await invoke("run_breach_check");
        if (!findings || findings.length === 0) {
          out.innerHTML = `<div class="audit-row" style="justify-content:center;color:#34d399;">${escapeHtml(t("audit.hibpClean"))}</div>`;
        } else {
          out.innerHTML = findings
            .map(
              (f) => `<div class="audit-row clickable" data-jump-entry="${escapeHtml(f.id)}">
                <span><strong>${escapeHtml(f.title)}</strong> · ${escapeHtml(t("audit.hibpHit", { count: Number(f.breach_count).toLocaleString(locale()) }))}</span>
                <span class="audit-tag breach">${escapeHtml(t("audit.tagBreach"))}</span>
              </div>`
            )
            .join("");
        }
      } catch (err) {
        out.innerHTML = `<div class="audit-row" style="justify-content:center;color:#fca5a5;">${escapeHtml(t("audit.hibpErr", { err }))}</div>`;
      } finally {
        btn.disabled = false;
        btn.textContent = t("audit.hibpRun");
      }
    });
    $("audit-hibp-results").addEventListener("click", async (e) => {
      const row = e.target.closest("[data-jump-entry]");
      if (row) await jumpToEntryFromAudit(row.dataset.jumpEntry);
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
        for (const tab of ["general", "master", "backup"]) {
          $(`tab-${tab}`).classList.toggle("hidden", tab !== target);
        }
      });
    });
    $("select-autolock").addEventListener("change", async (e) => {
      await invoke("set_auto_lock_secs", { secs: Number(e.target.value) });
      await refreshStatus();
      showToast(t("toast.autoLockSaved"), "success");
    });

    // Opt-In SHA-256 Verified In-App Updater
    $("btn-check-update").addEventListener("click", async () => {
      const btn = $("btn-check-update");
      const box = $("update-status-box");
      const installRow = $("update-install-row");
      btn.disabled = true;
      btn.textContent = t("upd.checking");
      box.className = "update-status";
      box.textContent = t("upd.connecting");
      box.classList.remove("hidden");
      installRow.classList.add("hidden");
      state.latestUpdateInfo = null;

      try {
        const res = await invoke("check_for_updates");
        state.latestUpdateInfo = res;
        if (res.update_available) {
          box.className = "update-status";
          box.textContent = t("upd.available", {
            latest: res.latest_version,
            current: res.current_version,
            asset: res.asset_name,
          });
          installRow.classList.remove("hidden");
          $("btn-install-update").disabled = !(res.asset_url && res.sha256sums_url);
        } else {
          box.className = "update-status ok";
          box.textContent = t("upd.upToDate", { current: res.current_version });
        }
      } catch (err) {
        box.className = "update-status err";
        box.textContent = String(err);
      } finally {
        btn.disabled = false;
        btn.textContent = t("upd.checkBtn");
      }
    });

    $("btn-install-update").addEventListener("click", async () => {
      const info = state.latestUpdateInfo;
      if (!info?.asset_url || !info?.sha256sums_url) return;
      const btn = $("btn-install-update");
      const box = $("update-status-box");
      btn.disabled = true;
      btn.textContent = t("upd.downloading");
      try {
        const res = await invoke("install_verified_update", {
          assetUrl: info.asset_url,
          sha256sumsUrl: info.sha256sums_url,
        });
        box.className = "update-status ok";
        box.textContent = `${res.message}\nSHA-256: ${res.verified_sha256}`;
        showToast(t("upd.verifiedToast"), "success");
      } catch (err) {
        box.className = "update-status err";
        box.textContent = String(err);
        showToast(String(err), "error");
        btn.disabled = false;
        btn.textContent = t("upd.installBtn");
      }
    });

    $("btn-open-release").addEventListener("click", async () => {
      if (!state.latestUpdateInfo?.release_url) return;
      try {
        await invoke("open_entry_url", { url: state.latestUpdateInfo.release_url });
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
        errEl.textContent = t("create.errMismatch");
        errEl.classList.remove("hidden");
        return;
      }
      try {
        await invoke("change_master_password", { currentPassword: cur, newPassword: npw });
        $("form-change-master").reset();
        showToast(t("toast.masterChanged"), "success");
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      }
    });

    // Rotate Vault Key
    $("btn-rotate-key").addEventListener("click", async () => {
      const pw = $("rk-pw").value;
      if (!pw) {
        showToast(t("toast.needMasterPw"), "error");
        return;
      }
      try {
        const res = await invoke("rotate_vault_key", { masterPassword: pw, newRecovery: true });
        $("rk-pw").value = "";
        await refreshStatus();
        if (res.recovery_code) {
          $("rk-result").textContent = `Recovery Code (Gen #${res.key_generation}): ${res.recovery_code}`;
          $("rk-result").classList.remove("hidden");
        }
        showToast(t("toast.keyRotated", { gen: res.key_generation }), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Print Emergency Kit from Settings
    $("btn-settings-print-kit").addEventListener("click", async () => {
      const pw = $("ek-pw").value;
      if (!pw) {
        showToast(t("toast.needMasterPw"), "error");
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

    // Export Encrypted Backup
    $("btn-export-backup").addEventListener("click", async () => {
      const expPw = $("exp-pw").value;
      if (!expPw) {
        showToast(t("toast.needExportPw"), "error");
        return;
      }
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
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
        showToast(t("toast.backupExported", { path: keyPath }), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Import Encrypted .aegis Backup (+ .key file)
    $("btn-import-encrypted").addEventListener("click", async () => {
      const expPw = $("imp-backup-pw").value;
      if (!expPw) {
        showToast(t("toast.needBackupPw"), "error");
        return;
      }
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
        return;
      }
      const backupPath = await tauriDialog.open({
        multiple: false,
        filters: [{ name: "Aegis Vault Backup", extensions: ["aegis"] }],
      });
      if (!backupPath || typeof backupPath !== "string") return;

      const keyPath = await tauriDialog.open({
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
        showToast(t("toast.backupImported", { n: count }), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Import Chrome / Edge / Brave / Firefox / Bitwarden / KeePass CSV
    $("btn-import-csv").addEventListener("click", async () => {
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
        return;
      }
      const file = await tauriDialog.open({
        multiple: false,
        filters: [{ name: "CSV", extensions: ["csv"] }],
      });
      if (!file || typeof file !== "string") return;
      try {
        const count = await invoke("import_csv_file", { inputPath: file, format: "auto" });
        await refreshStatus();
        await refreshEntries();
        showToast(t("toast.csvImported", { n: count }), "success");
      } catch (err) {
        showToast(String(err), "error");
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
        showToast(t("toast.proNeedKey"), "error");
        $("pro-key-input").focus();
        return;
      }
      try {
        const st = await invoke("activate_license", { licenseKey: key });
        $("pro-key-input").value = "";
        state.status = st;
        syncTopSecretUi(st);
        showToast(t("toast.proActivated"), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });
    $("btn-deactivate-pro").addEventListener("click", async () => {
      try {
        const st = await invoke("deactivate_license");
        state.status = st;
        syncTopSecretUi(st);
        showToast(t("toast.proDeactivated"), "info");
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
        for (const tab of ["usbkey", "portable", "shield", "duress", "shamir"]) {
          $(`ts-tab-${tab}`).classList.toggle("hidden", tab !== target);
        }
      });
    });

    // Refresh USB drives & folder picker
    $("btn-refresh-usb").addEventListener("click", () => refreshUsbDriveLists());
    $("btn-refresh-portable-usb").addEventListener("click", () => refreshUsbDriveLists());
    const pickDriveFolder = async () => {
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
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
        showToast(t("toast.selectUsbFirst"), "error");
        return;
      }
      const label = $("usb-key-label").value.trim() || "Primary USB Key";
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
        showToast(`USB Key OK (${res.key_file_path})`, "success");
      } catch (err) {
        handleProAwareError(err);
      }
    });

    // Clone Backup USB Key
    $("btn-clone-backup-usb").addEventListener("click", async () => {
      const drivePath = $("usb-drive-select").value;
      if (!drivePath) {
        showToast(t("toast.selectUsbFirst"), "error");
        return;
      }
      const label = $("usb-key-label").value.trim() || "Backup USB Key";
      try {
        const res = await invoke("provision_usb_key", {
          drivePath,
          role: "backup",
          label,
          removeLocalKey: false,
        });
        await refreshStatus();
        await refreshUsbDriveLists(drivePath);
        showToast(`Backup USB Key OK (${res.key_file_path})`, "success");
      } catch (err) {
        handleProAwareError(err);
      }
    });

    // Restore Standard Mode (Zero-Lockout: always Free)
    $("btn-restore-standard").addEventListener("click", async () => {
      try {
        await invoke("restore_local_key_from_usb");
        await refreshStatus();
        showToast(t("toast.stdRestored"), "success");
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
        showToast(targetChecked ? t("toast.dmsOn") : t("toast.dmsOff"), "info");
      } catch (err) {
        e.target.checked = !targetChecked;
        handleProAwareError(err);
      }
    });

    // Create Zero-Footprint Portable Top-Secret USB
    $("btn-create-portable").addEventListener("click", async () => {
      const drivePath = $("portable-drive-select").value;
      if (!drivePath) {
        showToast(t("toast.selectUsbFirst"), "error");
        return;
      }
      const resEl = $("portable-result");
      resEl.classList.add("hidden");
      try {
        const outDir = await invoke("create_portable_usb", { drivePath });
        await refreshUsbDriveLists(drivePath);
        resEl.textContent = `✓ ${outDir}`;
        resEl.classList.remove("hidden");
        showToast(t("toast.portableDone"), "success");
      } catch (err) {
        handleProAwareError(err);
      }
    });

    // Windows Privacy Shield live toggle
    $("toggle-privacy-shield").addEventListener("change", async (e) => {
      const targetChecked = e.target.checked;
      try {
        await invoke("set_privacy_shield", { enabled: targetChecked });
        await refreshStatus();
        showToast(targetChecked ? t("toast.shieldOn") : t("toast.shieldOff"), "info");
      } catch (err) {
        e.target.checked = !targetChecked;
        handleProAwareError(err);
      }
    });

    // Suggest passphrase for Duress
    $("btn-suggest-duress").addEventListener("click", async () => {
      const phrase = await invoke("suggest_passphrase", { words: 6 });
      $("duress-new-pw").value = phrase;
      $("duress-confirm-pw").value = phrase;
      $("duress-new-pw").type = "text";
      $("duress-confirm-pw").type = "text";
    });

    // Configure Duress Vault
    $("form-duress").addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("duress-error");
      errEl.classList.add("hidden");
      const cur = $("duress-current-pw").value;
      const dpw = $("duress-new-pw").value;
      const conf = $("duress-confirm-pw").value;
      const populateDecoys = $("duress-populate-decoys").checked;

      if (dpw !== conf) {
        errEl.textContent = t("create.errMismatch");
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
        showToast(t("toast.duressSaved"), "success");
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

    // Remove Duress Vault (Zero-Lockout: always Free)
    $("btn-remove-duress").addEventListener("click", async () => {
      try {
        await invoke("remove_duress_vault");
        await refreshStatus();
        showToast(t("toast.duressRemoved"), "info");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // =========================================================================
    // v1.2.0: Auto-Type, Offline 2FA QR, Document Safe, Shamir 2-of-3, Panic-Erase & Sync
    // =========================================================================

    // Global Offline Auto-Type (minimizes window & types username -> Tab -> password; Shift+Click = Enter)
    $("btn-autotype-entry")?.addEventListener("click", async (e) => {
      if (!state.detail) return;
      try {
        await invoke("auto_type_entry", {
          id: state.detail.id,
          pressEnter: Boolean(e.shiftKey),
        });
        showToast(t("toast.autotypeDone"), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Offline 2FA QR-PNG scanner in Entry Drawer
    $("btn-scan-totp-qr")?.addEventListener("click", async () => {
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
        return;
      }
      const file = await tauriDialog.open({
        multiple: false,
        filters: [{ name: "QR Code PNG", extensions: ["png"] }],
      });
      if (!file || typeof file !== "string") return;
      try {
        const res = await invoke("import_totp_qr", { input: file, isFilePath: true });
        $("entry-totp").value = res.secret;
        $("entry-totp").type = "text";
        if (!$("entry-title").value.trim() && res.issuer) {
          $("entry-title").value = res.issuer;
        }
        if (!$("entry-username").value.trim() && res.account) {
          $("entry-username").value = res.account;
        }
        showToast(t("toast.totpQrOk"), "success");
      } catch (err) {
        showToast(String(err), "error");
      }
    });

    // Encrypted Document Safe (Attach / Export / Shred)
    $("btn-add-attachment")?.addEventListener("click", async () => {
      if (!state.detail) return;
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
        return;
      }
      const file = await tauriDialog.open({ multiple: false });
      if (!file || typeof file !== "string") return;
      try {
        const meta = await invoke("add_entry_attachment", {
          entryId: state.detail.id,
          filePath: file,
        });
        await refreshAttachments(state.detail.id);
        showToast(t("toast.docAdded", { name: meta.filename }), "success");
      } catch (err) {
        handleProAwareError(err);
      }
    });

    $("detail-attachments-list")?.addEventListener("click", async (e) => {
      const expBtn = e.target.closest("[data-export-doc]");
      if (expBtn) {
        if (!tauriDialog) {
          showToast(t("toast.dialogUnavailable"), "error");
          return;
        }
        const docId = expBtn.dataset.exportDoc;
        const defaultName = expBtn.dataset.docName || "document.bin";
        const outPath = await tauriDialog.save({ defaultPath: defaultName });
        if (!outPath) return;
        try {
          const name = await invoke("export_entry_attachment", { docId, outputPath: outPath });
          showToast(t("toast.docExported", { name }), "success");
        } catch (err) {
          showToast(String(err), "error");
        }
        return;
      }
      const delBtn = e.target.closest("[data-delete-doc]");
      if (delBtn && state.detail) {
        try {
          await invoke("delete_entry_attachment", { docId: delBtn.dataset.deleteDoc });
          await refreshAttachments(state.detail.id);
          showToast(t("toast.docDeleted"), "info");
        } catch (err) {
          showToast(String(err), "error");
        }
      }
    });

    // Panic-Erase (Self-Destruct on failed unlock attempts)
    $("select-panic-wipe")?.addEventListener("change", async (e) => {
      const prev = state.status?.panic_wipe_attempts || 0;
      const attempts = Number(e.target.value);
      try {
        const st = await invoke("set_panic_wipe_attempts", { attempts });
        state.status = st;
        syncTopSecretUi(st);
        showToast(t("toast.panicSaved"), "success");
      } catch (err) {
        e.target.value = String(prev);
        handleProAwareError(err);
      }
    });

    // Shamir 2-of-3 Family & Estate Shares (Generate, Copy, Print 3 A4 Certificates, Combine)
    $("btn-gen-shamir")?.addEventListener("click", async () => {
      try {
        const shares = await invoke("generate_shamir_shares", { threshold: 2, total: 3 });
        state.shamirShares = shares;
        const out = $("shamir-shares-out");
        out.innerHTML = shares
          .map(
            (sh, idx) => `<div class="shamir-share-card">
              <div class="shamir-share-head">
                <span class="field-row-label">${escapeHtml(t("shamir.shareLabel", { idx: sh.index, total: sh.total, threshold: sh.threshold }))}</span>
                <button type="button" class="btn-copy btn-sm" data-copy-share="${idx}">${escapeHtml(t("btn.copy"))}</button>
              </div>
              <div class="shamir-share-code">${escapeHtml(sh.formatted)}</div>
            </div>`
          )
          .join("");
        out.classList.remove("hidden");
        $("btn-print-shamir")?.classList.remove("hidden");
      } catch (err) {
        handleProAwareError(err);
      }
    });

    $("shamir-shares-out")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-copy-share]");
      if (!btn) return;
      const sh = state.shamirShares[Number(btn.dataset.copyShare)];
      if (sh) copyWithAutoClear(`Shamir #${sh.index}`, sh.formatted, btn);
    });

    $("btn-print-shamir")?.addEventListener("click", () => {
      triggerShamirPrint(state.shamirShares);
    });

    $("btn-ts-combine-shamir")?.addEventListener("click", async () => {
      const s1 = $("ts-shamir-in1").value.trim();
      const s2 = $("ts-shamir-in2").value.trim();
      const out = $("ts-shamir-combined");
      try {
        const key = await invoke("combine_shamir_shares", { shares: [s1, s2] });
        out.textContent = key;
        out.classList.remove("hidden");
        showToast(t("shamir.recOk"), "success");
      } catch (err) {
        out.classList.add("hidden");
        showToast(String(err), "error");
      }
    });

    // Lockscreen Shamir 2-of-3 Reconstructor (Zero-Lockout: works even when locked!)
    $("btn-open-shamir-recover")?.addEventListener("click", () => {
      $("form-shamir-recover").reset();
      $("lock-shamir-error").classList.add("hidden");
      $("modal-shamir-recover").classList.remove("hidden");
      $("lock-shamir-1").focus();
    });

    $("form-shamir-recover")?.addEventListener("submit", async (e) => {
      e.preventDefault();
      const errEl = $("lock-shamir-error");
      errEl.classList.add("hidden");
      const s1 = $("lock-shamir-1").value.trim();
      const s2 = $("lock-shamir-2").value.trim();
      try {
        const key = await invoke("combine_shamir_shares", { shares: [s1, s2] });
        $("unlock-sk").value = key;
        $("unlock-sk-group").classList.remove("hidden");
        $("form-shamir-recover").reset();
        closeAllModals();
        showToast(t("shamir.recOk"), "success");
        $("unlock-pw").focus();
      } catch (err) {
        errEl.textContent = String(err);
        errEl.classList.remove("hidden");
      }
    });

    // Offline Vault Merge Sync (PC <-> USB / NAS / Syncthing)
    $("btn-merge-vault")?.addEventListener("click", async () => {
      const pw = $("merge-vault-pw").value;
      if (!pw) {
        showToast(t("toast.needBackupPw"), "error");
        return;
      }
      if (!tauriDialog) {
        showToast(t("toast.dialogUnavailable"), "error");
        return;
      }
      const backupPath = await tauriDialog.open({
        multiple: false,
        filters: [{ name: "Aegis Vault", extensions: ["aegis"] }],
      });
      if (!backupPath || typeof backupPath !== "string") return;

      const keyPath = await tauriDialog.open({
        defaultPath: `${backupPath}.key`,
        multiple: false,
        filters: [{ name: "Aegis Secret Key", extensions: ["key"] }],
      });
      if (!keyPath || typeof keyPath !== "string") return;

      try {
        const sum = await invoke("merge_external_vault", {
          backupPath,
          keyPath,
          password: pw,
        });
        $("merge-vault-pw").value = "";
        await refreshStatus();
        await refreshEntries();
        showToast(
          t("toast.syncDone", {
            added: sum.added,
            updated: sum.updated,
            kept: sum.kept_local,
            hist: sum.history_preserved,
          }),
          "success"
        );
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
        handleLockedState(t("toast.lockedShortcut"));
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
        handleLockedState(t("toast.autoLocked"));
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
    window.AegisI18n?.applyLang(window.AegisI18n.getLang(), false);
    bindEvents();

    if (tauriEvent) {
      tauriEvent.listen("vault-auto-locked", () => {
        handleLockedState(t("toast.autoLocked"));
      });
      tauriEvent.listen("vault-usb-pulled", async () => {
        handleLockedState(t("toast.usbPulled"));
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
