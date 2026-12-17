//! Aegis Vault — Clean, Offline-First Native Desktop GUI (`eframe` / `egui`).
//!
//! `unsafe` code is strictly forbidden in this crate.

#![forbid(unsafe_code)]
#![deny(warnings)]
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme;

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Layout, Margin, ProgressBar, RichText, ScrollArea, Stroke,
    TextEdit, Vec2,
};
use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    audit_vault, generate_diceware_passphrase, generate_password, generate_totp_code,
    load_secret_key_file, load_vault_file, save_secret_key_file, save_vault_atomic,
    validate_totp_secret, AuditReport, BruteForceGuard, GeneratorOptions, KdfParams,
    MasterPassword, SecretKey, UnlockedVault, VaultEntry, VaultError, DEFAULT_AUTO_LOCK_SECS,
    MIN_PASSWORD_LENGTH,
};
use vault_os::{
    disable_core_dumps, install_secure_panic_hook, ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS,
};
use zeroize::{Zeroize, Zeroizing};

use crate::theme::{
    apply_theme, card_frame, danger_button, primary_button, ACCENT, BG_CARD, BG_CARD_HOVER,
    BG_MAIN, BG_PANEL, BG_SELECTED, BORDER, DANGER, SUCCESS, TEXT_MUTED, TEXT_PRIMARY, WARNING,
};

fn default_vault_path() -> PathBuf {
    if let Ok(path) = std::env::var("AEGIS_VAULT_PATH") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata)
            .join("aegis-vault")
            .join("vault.aegis");
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home)
            .join(".aegis-vault")
            .join("vault.aegis");
    }
    PathBuf::from("vault.aegis")
}

fn default_key_path(vault_path: &Path) -> PathBuf {
    if let Ok(path) = std::env::var("AEGIS_SECRET_KEY_PATH") {
        if !path.trim().is_empty() {
            return PathBuf::from(path);
        }
    }
    let parent = vault_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    parent.join("vault.key")
}

fn parse_cli_paths() -> (PathBuf, PathBuf) {
    let mut vault_override: Option<PathBuf> = None;
    let mut key_override: Option<PathBuf> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--vault" {
            if let Some(val) = args.next() {
                vault_override = Some(PathBuf::from(val));
            }
        } else if arg == "--key-file" {
            if let Some(val) = args.next() {
                key_override = Some(PathBuf::from(val));
            }
        }
    }
    let vault = vault_override.unwrap_or_else(default_vault_path);
    let key = key_override.unwrap_or_else(|| default_key_path(&vault));
    (vault, key)
}

enum WorkerResult {
    Created(Result<CreatedBundle, String>),
    Unlocked(Result<UnlockedVault, String>),
}

struct CreatedBundle {
    vault: UnlockedVault,
    secret_key_text: Zeroizing<String>,
    recovery_code_text: Option<Zeroizing<String>>,
    kdf_summary: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    WelcomeCreate,
    WelcomeBackup,
    Locked,
    Unlocked,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModalKind {
    None,
    EntryForm { editing_index: Option<usize> },
    Generator,
    Audit,
    ConfirmDelete,
}

struct EntryFormState {
    title: String,
    username: String,
    password: Zeroizing<String>,
    show_password: bool,
    url: String,
    tags: String,
    totp_secret: Zeroizing<String>,
    notes: Zeroizing<String>,
    favorite: bool,
    error: Option<String>,
}

impl EntryFormState {
    fn empty() -> Self {
        Self {
            title: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            show_password: false,
            url: String::new(),
            tags: String::new(),
            totp_secret: Zeroizing::new(String::new()),
            notes: Zeroizing::new(String::new()),
            favorite: false,
            error: None,
        }
    }

    fn from_entry(entry: &VaultEntry) -> Self {
        Self {
            title: entry.title.clone(),
            username: entry.username.clone(),
            password: Zeroizing::new(entry.password.clone()),
            show_password: false,
            url: entry.url.clone().unwrap_or_default(),
            tags: entry.tags.join(", "),
            totp_secret: Zeroizing::new(entry.totp_secret.clone().unwrap_or_default()),
            notes: Zeroizing::new(entry.notes.clone().unwrap_or_default()),
            favorite: entry.favorite,
            error: None,
        }
    }

    fn clear(&mut self) {
        self.title.clear();
        self.username.clear();
        self.password.zeroize();
        self.show_password = false;
        self.url.clear();
        self.tags.clear();
        self.totp_secret.zeroize();
        self.notes.zeroize();
        self.favorite = false;
        self.error = None;
    }
}

#[allow(clippy::struct_excessive_bools)]
struct GeneratorModalState {
    diceware: bool,
    length: usize,
    words: usize,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    output: Zeroizing<String>,
}

impl GeneratorModalState {
    fn new() -> Self {
        let mut s = Self {
            diceware: false,
            length: 24,
            words: 6,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            output: Zeroizing::new(String::new()),
        };
        s.regenerate();
        s
    }

    fn regenerate(&mut self) {
        if self.diceware {
            if let Ok(p) = generate_diceware_passphrase(self.words, "-") {
                self.output = p;
            }
        } else {
            let opts = GeneratorOptions {
                length: self.length,
                lowercase: self.lowercase,
                uppercase: self.uppercase,
                digits: self.digits,
                symbols: self.symbols,
            };
            if let Ok(p) = generate_password(opts) {
                self.output = p;
            }
        }
    }

    fn clear_output(&mut self) {
        self.output.zeroize();
    }
}

struct ClipboardStatus {
    label: String,
    copied_at: Instant,
    timeout: Duration,
    guard: ClipboardGuard,
}

#[allow(clippy::struct_excessive_bools)]
struct AegisGuiApp {
    vault_path: PathBuf,
    key_path: PathBuf,
    view: ActiveView,
    vault: Option<UnlockedVault>,

    // Auth / setup fields (all zeroized on clear/lock)
    pw_input: Zeroizing<String>,
    pw_confirm: Zeroizing<String>,
    show_pw_input: bool,
    secret_key_manual: Zeroizing<String>,
    auth_error: Option<String>,
    security_banner: Option<String>,

    // Backup display after initial vault creation
    created_secret_key: Zeroizing<String>,
    created_recovery_code: Option<Zeroizing<String>>,
    created_kdf_info: String,
    backup_acknowledged: bool,

    // Background worker for Argon2id
    worker_rx: Option<Receiver<WorkerResult>>,
    busy_message: Option<String>,

    // Main view state
    search_query: String,
    favorites_only: bool,
    selected_entry_id: Option<[u8; 16]>,
    reveal_password: bool,
    show_history: bool,
    modal: ModalKind,
    entry_form: EntryFormState,
    generator: GeneratorModalState,
    audit_report: Option<AuditReport>,

    // Auto-lock & clipboard feedback
    last_activity: Instant,
    auto_lock_secs: u64,
    clipboard_status: Option<ClipboardStatus>,
    toast: Option<(String, Instant, Color32)>,
}

impl AegisGuiApp {
    fn new(vault_path: PathBuf, key_path: PathBuf, startup_warning: Option<String>) -> Self {
        let initial_view = if vault_path.exists() {
            ActiveView::Locked
        } else {
            ActiveView::WelcomeCreate
        };

        Self {
            vault_path,
            key_path,
            view: initial_view,
            vault: None,
            pw_input: Zeroizing::new(String::new()),
            pw_confirm: Zeroizing::new(String::new()),
            show_pw_input: false,
            secret_key_manual: Zeroizing::new(String::new()),
            auth_error: None,
            security_banner: startup_warning,
            created_secret_key: Zeroizing::new(String::new()),
            created_recovery_code: None,
            created_kdf_info: String::new(),
            backup_acknowledged: false,
            worker_rx: None,
            busy_message: None,
            search_query: String::new(),
            favorites_only: false,
            selected_entry_id: None,
            reveal_password: false,
            show_history: false,
            modal: ModalKind::None,
            entry_form: EntryFormState::empty(),
            generator: GeneratorModalState::new(),
            audit_report: None,
            last_activity: Instant::now(),
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            clipboard_status: None,
            toast: None,
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>, color: Color32) {
        self.toast = Some((msg.into(), Instant::now(), color));
    }

    fn copy_to_private_clipboard(&mut self, label: &str, secret: &Zeroizing<String>) {
        let timeout = Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS);
        match ClipboardGuard::copy_secret(secret, timeout) {
            Ok(guard) => {
                self.clipboard_status = Some(ClipboardStatus {
                    label: label.to_owned(),
                    copied_at: Instant::now(),
                    timeout,
                    guard,
                });
                self.set_toast(
                    format!("{label} kopiert — wird in {DEFAULT_CLIPBOARD_CLEAR_SECS}s automatisch gelöscht"),
                    SUCCESS,
                );
            }
            Err(err) => {
                self.set_toast(format!("Zwischenablage-Fehler: {err}"), DANGER);
            }
        }
    }

    fn lock_vault(&mut self, reason: Option<&str>) {
        self.vault = None; // Immediately drops & zeroizes VaultKey and VaultPayload.
        self.pw_input.zeroize();
        self.pw_confirm.zeroize();
        self.secret_key_manual.zeroize();
        self.created_secret_key.zeroize();
        self.created_recovery_code = None;
        self.entry_form.clear();
        self.generator.clear_output();
        self.audit_report = None;
        self.search_query.clear();
        self.selected_entry_id = None;
        self.reveal_password = false;
        self.show_history = false;
        self.modal = ModalKind::None;
        if let Some(clip) = self.clipboard_status.take() {
            let _ = clip.guard.clear_now();
        }
        self.view = ActiveView::Locked;
        if let Some(msg) = reason {
            self.set_toast(msg, WARNING);
        }
    }

    fn start_create_vault(&mut self) {
        if self.worker_rx.is_some() {
            return;
        }
        if self.pw_input.chars().count() < MIN_PASSWORD_LENGTH {
            self.auth_error = Some(format!(
                "Mindestens {MIN_PASSWORD_LENGTH} Zeichen erforderlich."
            ));
            return;
        }
        if self.pw_input.as_str() != self.pw_confirm.as_str() {
            self.auth_error = Some("Die beiden Passwörter stimmen nicht überein.".to_owned());
            return;
        }
        let mp = MasterPassword::new(self.pw_input.as_str().to_owned());
        if let Err(err) = vault_core::validate_master_password(&mp, &[]) {
            self.auth_error = Some(err.to_string());
            return;
        }

        self.pw_input.zeroize();
        self.pw_confirm.zeroize();
        self.auth_error = None;
        self.busy_message =
            Some("Kalibriere Argon2id & verschlüssele neuen Vault (ca. 1 Sekunde)...".to_owned());

        let vault_path = self.vault_path.clone();
        let key_path = self.key_path.clone();
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);

        std::thread::spawn(move || {
            let res = (|| -> Result<CreatedBundle, String> {
                let params = KdfParams::calibrate().map_err(|e| e.to_string())?;
                let (unlocked, secret_key, recovery_code, vault_file) =
                    UnlockedVault::create(&mp, params, true).map_err(|e| e.to_string())?;
                save_vault_atomic(&vault_path, &vault_file).map_err(|e| e.to_string())?;
                save_secret_key_file(&key_path, &secret_key).map_err(|e| e.to_string())?;
                let kdf_summary = format!(
                    "Argon2id: {} MiB RAM · {} Iterationen · {} Lanes",
                    params.memory_kib / 1024,
                    params.iterations,
                    params.parallelism
                );
                Ok(CreatedBundle {
                    vault: unlocked,
                    secret_key_text: secret_key.to_formatted(),
                    recovery_code_text: recovery_code.map(|r| r.to_formatted()),
                    kdf_summary,
                })
            })();
            let _ = tx.send(WorkerResult::Created(res));
        });
    }

    fn start_unlock(&mut self) {
        if self.worker_rx.is_some() || self.pw_input.is_empty() {
            return;
        }

        let mp = MasterPassword::new(self.pw_input.as_str().to_owned());
        let manual_sk = Zeroizing::new(self.secret_key_manual.as_str().to_owned());
        self.pw_input.zeroize();
        self.auth_error = None;
        self.busy_message = Some("Entsperre Vault (Argon2id + XChaCha20-Poly1305)...".to_owned());

        let vault_path = self.vault_path.clone();
        let key_path = self.key_path.clone();
        let (tx, rx) = mpsc::channel();
        self.worker_rx = Some(rx);

        std::thread::spawn(move || {
            let res = (|| -> Result<UnlockedVault, String> {
                let mut bf =
                    BruteForceGuard::load_for_vault(&vault_path).map_err(|e| e.to_string())?;
                bf.check_allowed().map_err(|e| e.to_string())?;

                let vault_file = load_vault_file(&vault_path).map_err(|e| e.to_string())?;
                let secret_key = if key_path.exists() {
                    load_secret_key_file(&key_path).map_err(|e| e.to_string())?
                } else {
                    SecretKey::parse_formatted(&manual_sk).map_err(|e| e.to_string())?
                };

                match UnlockedVault::open(&vault_file, &mp, &secret_key) {
                    Ok(unlocked) => {
                        let _ = bf.record_success();
                        Ok(unlocked)
                    }
                    Err(VaultError::AuthenticationFailed) => {
                        let delay = bf.record_failure().unwrap_or(0);
                        if delay > 0 {
                            Err(format!(
                                "Falsches Passwort oder falscher Secret Key (Versuch {}). Nächster Versuch in {delay}s.",
                                bf.failed_attempts()
                            ))
                        } else {
                            Err("Falsches Master-Passwort oder falscher Secret Key.".to_owned())
                        }
                    }
                    Err(e) => Err(e.to_string()),
                }
            })();
            let _ = tx.send(WorkerResult::Unlocked(res));
        });
    }

    fn poll_worker(&mut self) {
        let Some(ref rx) = self.worker_rx else {
            return;
        };
        let Ok(msg) = rx.try_recv() else {
            return;
        };
        self.worker_rx = None;
        self.busy_message = None;

        match msg {
            WorkerResult::Created(Ok(bundle)) => {
                if let Some(w) = bundle.vault.lock_warnings().first() {
                    self.security_banner = Some(w.clone());
                }
                self.auto_lock_secs = bundle.vault.payload().metadata.auto_lock_secs;
                self.vault = Some(bundle.vault);
                self.created_secret_key = bundle.secret_key_text;
                self.created_recovery_code = bundle.recovery_code_text;
                self.created_kdf_info = bundle.kdf_summary;
                self.backup_acknowledged = false;
                self.last_activity = Instant::now();
                self.view = ActiveView::WelcomeBackup;
            }
            WorkerResult::Unlocked(Ok(unlocked)) => {
                if let Some(w) = unlocked.lock_warnings().first() {
                    self.security_banner = Some(w.clone());
                }
                self.secret_key_manual.zeroize();
                self.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
                self.selected_entry_id = unlocked.payload().entries.first().map(|e| e.id);
                self.vault = Some(unlocked);
                self.last_activity = Instant::now();
                self.view = ActiveView::Unlocked;
                self.set_toast("Vault erfolgreich entsperrt.", SUCCESS);
            }
            WorkerResult::Created(Err(err)) | WorkerResult::Unlocked(Err(err)) => {
                self.auth_error = Some(err);
            }
        }
    }

    fn persist_vault(&mut self) -> Result<(), String> {
        let Some(ref mut v) = self.vault else {
            return Err("Vault ist gesperrt.".to_owned());
        };
        let sealed = v.seal().map_err(|e| e.to_string())?;
        save_vault_atomic(&self.vault_path, &sealed).map_err(|e| e.to_string())?;
        Ok(())
    }

    fn save_entry_form(&mut self, editing_index: Option<usize>) {
        let title = self.entry_form.title.trim().to_owned();
        if title.is_empty() {
            self.entry_form.error = Some("Bitte gib einen Titel an.".to_owned());
            return;
        }
        let totp_clean = self.entry_form.totp_secret.trim().to_owned();
        if !totp_clean.is_empty() {
            if let Err(e) = validate_totp_secret(&totp_clean) {
                self.entry_form.error = Some(format!("Ungültiges TOTP-Secret: {e}"));
                return;
            }
        }

        let password_val = if self.entry_form.password.is_empty() {
            match generate_password(GeneratorOptions::default()) {
                Ok(p) => p.as_str().to_owned(),
                Err(e) => {
                    self.entry_form.error = Some(e.to_string());
                    return;
                }
            }
        } else {
            self.entry_form.password.as_str().to_owned()
        };

        let username = self.entry_form.username.trim().to_owned();
        let url_opt = non_empty_opt(&self.entry_form.url);
        let notes_opt = non_empty_opt(&self.entry_form.notes);
        let totp_opt = if totp_clean.is_empty() {
            None
        } else {
            Some(totp_clean)
        };
        let tags: Vec<String> = self
            .entry_form
            .tags
            .split(',')
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect();
        let favorite = self.entry_form.favorite;

        let new_id = if let Some(idx) = editing_index {
            if let Some(ref mut v) = self.vault {
                if let Some(entry) = v.payload_mut().entries.get_mut(idx) {
                    entry.title = title;
                    entry.username = username;
                    entry.set_password(password_val);
                    entry.url = url_opt;
                    entry.notes = notes_opt;
                    entry.totp_secret = totp_opt;
                    entry.tags = tags;
                    entry.favorite = favorite;
                    entry.updated_at = current_unix_timestamp();
                    Some(entry.id)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            match VaultEntry::new(title, username, password_val) {
                Ok(mut entry) => {
                    entry.url = url_opt;
                    entry.notes = notes_opt;
                    entry.totp_secret = totp_opt;
                    entry.tags = tags;
                    entry.favorite = favorite;
                    let id = entry.id;
                    if let Some(ref mut v) = self.vault {
                        if let Err(e) = v.payload_mut().add_entry(entry) {
                            self.entry_form.error = Some(e.to_string());
                            return;
                        }
                    }
                    Some(id)
                }
                Err(e) => {
                    self.entry_form.error = Some(e.to_string());
                    return;
                }
            }
        };

        match self.persist_vault() {
            Ok(()) => {
                if let Some(id) = new_id {
                    self.selected_entry_id = Some(id);
                }
                self.entry_form.clear();
                self.modal = ModalKind::None;
                self.reveal_password = false;
                self.set_toast("Gespeichert & atomar verschlüsselt.", SUCCESS);
            }
            Err(e) => {
                self.entry_form.error = Some(format!("Speichern fehlgeschlagen: {e}"));
            }
        }
    }

    fn delete_selected_entry(&mut self) {
        let Some(target_id) = self.selected_entry_id else {
            return;
        };
        let mut removed = false;
        if let Some(ref mut v) = self.vault {
            if let Some(pos) = v.payload().entries.iter().position(|e| e.id == target_id) {
                let _ = v.payload_mut().entries.remove(pos);
                v.payload_mut().updated_at = current_unix_timestamp();
                removed = true;
            }
        }
        if removed {
            match self.persist_vault() {
                Ok(()) => {
                    self.selected_entry_id = self
                        .vault
                        .as_ref()
                        .and_then(|v| v.payload().entries.first().map(|e| e.id));
                    self.reveal_password = false;
                    self.set_toast("Eintrag gelöscht (Backup in .bak erhalten).", WARNING);
                }
                Err(e) => self.set_toast(format!("Fehler beim Speichern: {e}"), DANGER),
            }
        }
        self.modal = ModalKind::None;
    }

    fn selected_entry_index(&self) -> Option<usize> {
        let id = self.selected_entry_id?;
        let v = self.vault.as_ref()?;
        v.payload().entries.iter().position(|e| e.id == id)
    }

    fn update_timers(&mut self, ctx: &egui::Context) {
        let had_input = ctx.input(|i| {
            i.pointer.any_pressed()
                || i.pointer.any_released()
                || !i.events.is_empty()
                || i.raw_scroll_delta != Vec2::ZERO
        });
        if had_input {
            self.last_activity = Instant::now();
        }

        if self.view == ActiveView::Unlocked
            && self.auto_lock_secs > 0
            && self.last_activity.elapsed() >= Duration::from_secs(self.auto_lock_secs)
        {
            self.lock_vault(Some(
                "Automatisch nach Inaktivität gesperrt — Schlüssel aus dem RAM gelöscht.",
            ));
        }

        if let Some(ref clip) = self.clipboard_status {
            if clip.copied_at.elapsed() >= clip.timeout {
                self.clipboard_status = None;
            }
        }

        if let Some((_, ts, _)) = self.toast {
            if ts.elapsed() >= Duration::from_secs(6) {
                self.toast = None;
            }
        }

        // Keep auto-lock, clipboard countdown, TOTP countdown, and background worker responsive.
        if self.worker_rx.is_some() || self.clipboard_status.is_some() {
            ctx.request_repaint_after(Duration::from_millis(100));
        } else if self.view == ActiveView::Unlocked {
            ctx.request_repaint_after(Duration::from_millis(500));
        }
    }

    #[allow(clippy::too_many_lines)]
    fn render_welcome_create(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_MAIN))
            .show(ctx, |ui| {
                ui.with_layout(Layout::centered_and_justified(egui::Direction::TopDown), |ui| {
                    ui.set_max_width(480.0);
                    card_frame().show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("AEGIS VAULT")
                                    .size(26.0)
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.label(
                                RichText::new("Lokaler Zero-Knowledge-Passwort-Manager")
                                    .color(TEXT_MUTED),
                            );
                        });
                        ui.add_space(14.0);
                        ui.separator();
                        ui.add_space(10.0);

                        ui.label(RichText::new("Neuen verschlüsselten Vault erstellen").strong());
                        ui.label(
                            RichText::new(format!("Speicherort: {}", self.vault_path.display()))
                                .small()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(12.0);

                        ui.horizontal(|ui| {
                            ui.label("Master-Passwort (mind. 14 Zeichen):");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .small_button("Passphrase vorschlagen")
                                    .on_hover_text("Erzeugt eine sichere 6-Wort EFF-Diceware-Passphrase")
                                    .clicked()
                                {
                                    if let Ok(p) = generate_diceware_passphrase(6, "-") {
                                        self.pw_input = Zeroizing::new(p.as_str().to_owned());
                                        self.pw_confirm = Zeroizing::new(p.as_str().to_owned());
                                        self.show_pw_input = true;
                                        self.auth_error = None;
                                    }
                                }
                            });
                        });

                        let pw_resp = ui.add(
                            TextEdit::singleline(&mut *self.pw_input)
                                .password(!self.show_pw_input)
                                .desired_width(f32::INFINITY)
                                .hint_text("Starkes Master-Passwort oder Passphrase..."),
                        );

                        // Live zxcvbn strength bar
                        if !self.pw_input.is_empty() {
                            let est = zxcvbn::zxcvbn(&self.pw_input, &[]);
                            let score = u8::from(est.score());
                            let len_ok = self.pw_input.chars().count() >= MIN_PASSWORD_LENGTH;
                            let (bar_color, label) = match (score, len_ok) {
                                (4, true) => (SUCCESS, "Sehr stark (4/4) — bereit!"),
                                (3..=4, false) => (WARNING, "Zu kurz (mind. 14 Zeichen nötig)"),
                                (3, true) => (WARNING, "Gut (3/4) — noch etwas länger/komplexer"),
                                _ => (DANGER, "Zu schwach — bitte längere Passphrase wählen"),
                            };
                            #[allow(clippy::cast_lossless)]
                            let frac = f32::from(score + 1) / 5.0;
                            ui.add(
                                ProgressBar::new(frac)
                                    .fill(bar_color)
                                    .desired_height(6.0),
                            );
                            ui.label(RichText::new(label).small().color(bar_color));
                        }

                        ui.add_space(6.0);
                        ui.label("Master-Passwort bestätigen:");
                        let confirm_resp = ui.add(
                            TextEdit::singleline(&mut *self.pw_confirm)
                                .password(!self.show_pw_input)
                                .desired_width(f32::INFINITY)
                                .hint_text("Master-Passwort wiederholen..."),
                        );

                        ui.checkbox(&mut self.show_pw_input, "Passwort sichtbar anzeigen");

                        if let Some(ref err) = self.auth_error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).color(DANGER));
                        }

                        ui.add_space(12.0);
                        if let Some(ref busy) = self.busy_message {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new(busy).color(ACCENT));
                            });
                        } else {
                            let enter = (pw_resp.lost_focus() || confirm_resp.lost_focus())
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if ui
                                .add_sized(Vec2::new(ui.available_width(), 40.0), primary_button("Vault erstellen"))
                                .clicked()
                                || enter
                            {
                                self.start_create_vault();
                            }
                        }
                    });
                });
            });
    }

    fn render_welcome_backup(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_MAIN))
            .show(ctx, |ui| {
                ui.with_layout(Layout::centered_and_justified(egui::Direction::TopDown), |ui| {
                    ui.set_max_width(580.0);
                    card_frame().show(ui, |ui| {
                        ui.label(
                            RichText::new("Vault erstellt — Wichtige Sicherung")
                                .size(20.0)
                                .strong()
                                .color(SUCCESS),
                        );
                        ui.label(RichText::new(&self.created_kdf_info).small().color(TEXT_MUTED));
                        ui.add_space(10.0);

                        ui.label(
                            RichText::new("1. 128-Bit Secret Key (getrennt von Backups aufbewahren):")
                                .strong(),
                        );
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(self.created_secret_key.as_str())
                                    .monospace()
                                    .color(ACCENT),
                            );
                            if ui.button("Kopieren").clicked() {
                                let sk = Zeroizing::new(self.created_secret_key.as_str().to_owned());
                                self.copy_to_private_clipboard("Secret Key", &sk);
                            }
                        });

                        if let Some(ref rec) = self.created_recovery_code {
                            ui.add_space(10.0);
                            ui.label(
                                RichText::new("2. Einmaliger Recovery-Code (ausdrucken & offline verwahren):")
                                    .strong(),
                            );
                            ui.label(
                                RichText::new(rec.as_str())
                                    .monospace()
                                    .color(WARNING),
                            );
                            let rec_copy = Zeroizing::new(rec.as_str().to_owned());
                            if ui.button("Recovery-Code kopieren").clicked() {
                                self.copy_to_private_clipboard("Recovery-Code", &rec_copy);
                            }
                        }

                        ui.add_space(14.0);
                        ui.checkbox(
                            &mut self.backup_acknowledged,
                            "Ich habe meinen Secret Key und Recovery-Code sicher notiert.",
                        );
                        ui.add_space(10.0);

                        if ui
                            .add_enabled(
                                self.backup_acknowledged,
                                primary_button("Weiter zum Vault ->"),
                            )
                            .clicked()
                        {
                            self.created_secret_key.zeroize();
                            self.created_recovery_code = None;
                            self.view = ActiveView::Unlocked;
                            self.set_toast("Willkommen in Aegis Vault!", SUCCESS);
                        }
                    });
                });
            });
    }

    fn render_locked(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_MAIN))
            .show(ctx, |ui| {
                ui.with_layout(Layout::centered_and_justified(egui::Direction::TopDown), |ui| {
                    ui.set_max_width(440.0);
                    card_frame().show(ui, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new("AEGIS VAULT")
                                    .size(26.0)
                                    .strong()
                                    .color(ACCENT),
                            );
                            ui.label(
                                RichText::new("Vault ist gesperrt · Offline Zero-Knowledge")
                                    .color(TEXT_MUTED),
                            );
                        });
                        ui.add_space(16.0);

                        if let Some(ref banner) = self.security_banner {
                            ui.label(RichText::new(banner).small().color(WARNING));
                            ui.add_space(6.0);
                        }

                        ui.label("Master-Passwort:");
                        let pw_resp = ui.add(
                            TextEdit::singleline(&mut *self.pw_input)
                                .password(!self.show_pw_input)
                                .desired_width(f32::INFINITY)
                                .hint_text("Master-Passwort eingeben..."),
                        );
                        if self.worker_rx.is_none() && self.pw_input.is_empty() {
                            pw_resp.request_focus();
                        }

                        if !self.key_path.exists() {
                            ui.add_space(8.0);
                            ui.label("128-Bit Secret Key (vault.key nicht gefunden):");
                            ui.add(
                                TextEdit::singleline(&mut *self.secret_key_manual)
                                    .password(!self.show_pw_input)
                                    .desired_width(f32::INFINITY)
                                    .hint_text("AEGIS-XXXX-XXXX-..."),
                            );
                        }

                        ui.checkbox(&mut self.show_pw_input, "Eingabe anzeigen");

                        if let Some(ref err) = self.auth_error {
                            ui.add_space(6.0);
                            ui.label(RichText::new(err).color(DANGER));
                        }

                        ui.add_space(12.0);
                        if let Some(ref busy) = self.busy_message {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                ui.label(RichText::new(busy).color(ACCENT));
                            });
                        } else {
                            let enter = pw_resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if ui
                                .add_sized(
                                    Vec2::new(ui.available_width(), 40.0),
                                    primary_button("Entsperren"),
                                )
                                .clicked()
                                || enter
                            {
                                self.start_unlock();
                            }
                        }

                        ui.add_space(10.0);
                        ui.label(
                            RichText::new(format!("Vault: {}", self.vault_path.display()))
                                .small()
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });
    }

    #[allow(clippy::too_many_lines)]
    fn render_unlocked(&mut self, ctx: &egui::Context) {
        // 1. Top Toolbar (clean, uncluttered)
        egui::TopBottomPanel::top("top_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("AEGIS VAULT").strong().size(17.0).color(ACCENT));
                    ui.add_space(12.0);

                    ui.add(
                        TextEdit::singleline(&mut self.search_query)
                            .desired_width(240.0)
                            .hint_text("Suchen (Titel, Nutzer, URL, Tag)..."),
                    );

                    if ui
                        .selectable_label(self.favorites_only, "★ Favoriten")
                        .clicked()
                    {
                        self.favorites_only = !self.favorites_only;
                    }

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let rem = self
                            .auto_lock_secs
                            .saturating_sub(self.last_activity.elapsed().as_secs());
                        let lock_label = format!("Sperren ({}:{:02})", rem / 60, rem % 60);
                        if ui.button(lock_label).clicked() {
                            self.lock_vault(Some("Vault gesperrt & Schlüssel gezeroized."));
                            return;
                        }

                        if ui.button("Audit").clicked() {
                            if let Some(ref v) = self.vault {
                                if let Ok(rep) = audit_vault(v.payload(), DEFAULT_MAX_PASSWORD_AGE_DAYS) {
                                    self.audit_report = Some(rep);
                                    self.modal = ModalKind::Audit;
                                }
                            }
                        }

                        if ui.button("Generator").clicked() {
                            self.generator.regenerate();
                            self.modal = ModalKind::Generator;
                        }

                        if ui.add(primary_button("+ Neu")).clicked() {
                            self.entry_form.clear();
                            self.modal = ModalKind::EntryForm {
                                editing_index: None,
                            };
                        }
                    });
                });
            });

        // 2. Bottom Status / Clipboard Auto-Clear Bar
        egui::TopBottomPanel::bottom("bottom_bar")
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::symmetric(16, 8)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    if let Some(ref clip) = self.clipboard_status {
                        let elapsed = clip.copied_at.elapsed().as_secs_f32();
                        let total = clip.timeout.as_secs_f32().max(1.0);
                        let frac = (1.0 - (elapsed / total)).clamp(0.0, 1.0);
                        let secs_left = clip
                            .timeout
                            .as_secs()
                            .saturating_sub(clip.copied_at.elapsed().as_secs());
                        ui.label(
                            RichText::new(format!(
                                "{} in Zwischenablage — Auto-Clear in {}s",
                                clip.label, secs_left
                            ))
                            .small()
                            .color(SUCCESS),
                        );
                        ui.add(
                            ProgressBar::new(frac)
                                .desired_width(140.0)
                                .desired_height(8.0)
                                .fill(SUCCESS),
                        );
                    } else if let Some((ref msg, _, color)) = self.toast {
                        ui.label(RichText::new(msg).small().color(color));
                    } else {
                        let count = self.vault.as_ref().map_or(0, |v| v.payload().entries.len());
                        ui.label(
                            RichText::new(format!(
                                "Offline · {count} Einträge · Windows-Clipboard-Verlauf deaktiviert"
                            ))
                            .small()
                            .color(TEXT_MUTED),
                        );
                    }
                });
            });

        // 3. Left Entry List Sidebar
        egui::SidePanel::left("entry_sidebar")
            .resizable(true)
            .default_width(290.0)
            .min_width(220.0)
            .max_width(420.0)
            .frame(
                egui::Frame::new()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER))
                    .inner_margin(Margin::same(12)),
            )
            .show(ctx, |ui| {
                let items: Vec<([u8; 16], String, String, bool, bool)> = self
                    .vault
                    .as_ref()
                    .map_or_default(|v| {
                        v.payload()
                            .entries
                            .iter()
                            .filter(|e| e.matches(&self.search_query, None, self.favorites_only))
                            .map(|e| {
                                (
                                    e.id,
                                    e.title.clone(),
                                    e.username.clone(),
                                    e.favorite,
                                    e.totp_secret.is_some(),
                                )
                            })
                            .collect()
                    });

                if items.is_empty() {
                    ui.add_space(28.0);
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new("Keine Einträge gefunden").color(TEXT_MUTED));
                        ui.add_space(10.0);
                        if ui.add(primary_button("+ Ersten Eintrag anlegen")).clicked() {
                            self.entry_form.clear();
                            self.modal = ModalKind::EntryForm {
                                editing_index: None,
                            };
                        }
                    });
                    return;
                }

                ScrollArea::vertical().show(ui, |ui| {
                    for (id, title, username, fav, has_totp) in items {
                        let selected = self.selected_entry_id == Some(id);
                        let fill = if selected { BG_SELECTED } else { BG_CARD };
                        let stroke = if selected {
                            Stroke::new(1.2_f32, ACCENT)
                        } else {
                            Stroke::new(1.0_f32, BORDER)
                        };

                        let resp = egui::Frame::new()
                            .fill(fill)
                            .stroke(stroke)
                            .corner_radius(CornerRadius::same(10))
                            .inner_margin(Margin::symmetric(12, 10))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    let prefix = if fav { "★ " } else { "" };
                                    ui.label(
                                        RichText::new(format!("{prefix}{title}"))
                                            .strong()
                                            .color(TEXT_PRIMARY),
                                    );
                                    if has_totp {
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.label(
                                                RichText::new("2FA")
                                                    .small()
                                                    .strong()
                                                    .color(SUCCESS),
                                            );
                                        });
                                    }
                                });
                                if !username.is_empty() {
                                    ui.label(RichText::new(username).small().color(TEXT_MUTED));
                                }
                            })
                            .response
                            .interact(egui::Sense::click());

                        if resp.hovered() && !selected {
                            ctx.set_cursor_icon(egui::CursorIcon::PointingHand);
                        }
                        if resp.clicked() {
                            self.selected_entry_id = Some(id);
                            self.reveal_password = false;
                            self.show_history = false;
                        }
                        ui.add_space(4.0);
                    }
                });
            });

        // 4. Right Detail Panel
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(BG_MAIN).inner_margin(Margin::same(22)))
            .show(ctx, |ui| {
                self.render_entry_detail(ui);
            });

        // 5. Active Modal Overlay (if any)
        self.render_modals(ctx);
    }

    #[allow(clippy::too_many_lines)]
    fn render_entry_detail(&mut self, ui: &mut egui::Ui) {
        let Some(idx) = self.selected_entry_index() else {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(80.0);
                    ui.label(
                        RichText::new("Wähle links einen Eintrag aus oder klicke oben auf „+ Neu“.")
                            .size(16.0)
                            .color(TEXT_MUTED),
                    );
                });
            });
            return;
        };

        let Some(entry) = self
            .vault
            .as_ref()
            .and_then(|v| v.payload().entries.get(idx))
            .cloned()
        else {
            return;
        };

        ScrollArea::vertical().show(ui, |ui| {
            // Header row: Title + Actions
            ui.horizontal(|ui| {
                let star = if entry.favorite { "★ " } else { "" };
                ui.label(RichText::new(format!("{star}{}", entry.title)).size(24.0).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.add(danger_button("Löschen")).clicked() {
                        self.modal = ModalKind::ConfirmDelete;
                    }
                    if ui.button("Bearbeiten").clicked() {
                        self.entry_form = EntryFormState::from_entry(&entry);
                        self.modal = ModalKind::EntryForm {
                            editing_index: Some(idx),
                        };
                    }
                    let fav_btn = if entry.favorite { "★ Favorit" } else { "☆ Favorit" };
                    if ui.button(fav_btn).clicked() {
                        if let Some(ref mut v) = self.vault {
                            if let Some(e) = v.payload_mut().entries.get_mut(idx) {
                                e.favorite = !e.favorite;
                                e.updated_at = current_unix_timestamp();
                            }
                        }
                        if let Err(err) = self.persist_vault() {
                            self.set_toast(format!("Fehler: {err}"), DANGER);
                        }
                    }
                });
            });

            ui.add_space(16.0);

            // Credentials Card
            card_frame().show(ui, |ui| {
                ui.set_width(ui.available_width());

                // Username row
                ui.label(RichText::new("BENUTZERNAME").small().color(TEXT_MUTED));
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(if entry.username.is_empty() {
                            "—"
                        } else {
                            &entry.username
                        })
                        .size(16.0),
                    );
                    if !entry.username.is_empty() {
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Kopieren").clicked() {
                                let u = Zeroizing::new(entry.username.clone());
                                self.copy_to_private_clipboard("Benutzername", &u);
                            }
                        });
                    }
                });

                ui.add_space(10.0);
                ui.separator();
                ui.add_space(10.0);

                // Password row (masked by default)
                ui.label(RichText::new("PASSWORT").small().color(TEXT_MUTED));
                ui.horizontal(|ui| {
                    let pw_text = if self.reveal_password {
                        entry.password.as_str()
                    } else {
                        "••••••••••••••••"
                    };
                    ui.label(RichText::new(pw_text).monospace().size(16.0));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.add(primary_button("Kopieren")).clicked() {
                            let pw = Zeroizing::new(entry.password.clone());
                            self.copy_to_private_clipboard("Passwort", &pw);
                        }
                        let eye_label = if self.reveal_password {
                            "Verbergen"
                        } else {
                            "Zeigen"
                        };
                        if ui.button(eye_label).clicked() {
                            self.reveal_password = !self.reveal_password;
                        }
                    });
                });

                // Live RFC 6238 TOTP row (if configured)
                if let Some(ref secret) = entry.totp_secret {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
                    ui.label(RichText::new("2FA / TOTP (RFC 6238)").small().color(TEXT_MUTED));
                    match generate_totp_code(secret, now) {
                        Ok((code, rem)) => {
                            let pretty = if code.len() == 6 {
                                format!("{} {}", &code[..3], &code[3..])
                            } else {
                                code.as_str().to_owned()
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(pretty)
                                        .monospace()
                                        .size(22.0)
                                        .strong()
                                        .color(SUCCESS),
                                );
                                ui.label(RichText::new(format!("({rem}s)")).color(TEXT_MUTED));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui.button("Code kopieren").clicked() {
                                        self.copy_to_private_clipboard("TOTP-Code", &code);
                                    }
                                });
                            });
                            #[allow(clippy::cast_precision_loss)]
                            let frac = (rem as f32 / 30.0).clamp(0.0, 1.0);
                            ui.add(
                                ProgressBar::new(frac)
                                    .desired_height(5.0)
                                    .fill(if rem <= 5 { WARNING } else { SUCCESS }),
                            );
                        }
                        Err(e) => {
                            ui.label(RichText::new(format!("TOTP-Fehler: {e}")).color(DANGER));
                        }
                    }
                }

                // URL row
                if let Some(ref url) = entry.url {
                    ui.add_space(10.0);
                    ui.separator();
                    ui.add_space(10.0);

                    ui.label(RichText::new("WEBSITE").small().color(TEXT_MUTED));
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(url).color(ACCENT));
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.button("Kopieren").clicked() {
                                let u = Zeroizing::new(url.clone());
                                self.copy_to_private_clipboard("URL", &u);
                            }
                        });
                    });
                }
            });

            // Tags & Notes card (only shown if present)
            if !entry.tags.is_empty() || entry.notes.is_some() {
                ui.add_space(12.0);
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    if !entry.tags.is_empty() {
                        ui.label(RichText::new("TAGS").small().color(TEXT_MUTED));
                        ui.horizontal_wrapped(|ui| {
                            for tag in &entry.tags {
                                egui::Frame::new()
                                    .fill(BG_CARD_HOVER)
                                    .corner_radius(CornerRadius::same(12))
                                    .inner_margin(Margin::symmetric(10, 4))
                                    .show(ui, |ui| {
                                        ui.label(RichText::new(tag).small().color(ACCENT));
                                    });
                            }
                        });
                    }
                    if let Some(ref notes) = entry.notes {
                        if !entry.tags.is_empty() {
                            ui.add_space(10.0);
                        }
                        ui.label(RichText::new("NOTIZEN").small().color(TEXT_MUTED));
                        ui.label(notes);
                    }
                });
            }

            // Password History (if any previous passwords exist)
            if !entry.history.is_empty() {
                ui.add_space(12.0);
                card_frame().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "PASSWORT-VERLAUF ({} alte Versionen)",
                                entry.history.len()
                            ))
                            .small()
                            .color(TEXT_MUTED),
                        );
                        if ui
                            .small_button(if self.show_history {
                                "Ausblenden"
                            } else {
                                "Anzeigen"
                            })
                            .clicked()
                        {
                            self.show_history = !self.show_history;
                        }
                    });
                    if self.show_history {
                        ui.add_space(6.0);
                        for (i, hist) in entry.history.iter().rev().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("#{}", i + 1)).color(TEXT_MUTED));
                                let text = if self.reveal_password {
                                    hist.password.as_str()
                                } else {
                                    "••••••••••••"
                                };
                                ui.label(RichText::new(text).monospace());
                            });
                        }
                    }
                });
            }
        });
    }

    #[allow(clippy::too_many_lines)]
    fn render_modals(&mut self, ctx: &egui::Context) {
        match self.modal {
            ModalKind::None => {}
            ModalKind::EntryForm { editing_index } => {
                let heading = if editing_index.is_some() {
                    "Eintrag bearbeiten"
                } else {
                    "Neuer Eintrag"
                };
                egui::Window::new(heading)
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .fixed_size(Vec2::new(470.0, 440.0))
                    .show(ctx, |ui| {
                        ui.label("Titel *");
                        ui.add(
                            TextEdit::singleline(&mut self.entry_form.title)
                                .desired_width(f32::INFINITY)
                                .hint_text("z. B. GitHub, Gmail, Bank..."),
                        );

                        ui.label("Benutzername / E-Mail");
                        ui.add(
                            TextEdit::singleline(&mut self.entry_form.username)
                                .desired_width(f32::INFINITY)
                                .hint_text("name@example.com"),
                        );

                        ui.horizontal(|ui| {
                            ui.label("Passwort (leer = automatisch generieren)");
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Generieren").clicked() {
                                    if let Ok(pw) = generate_password(GeneratorOptions::default()) {
                                        self.entry_form.password = pw;
                                        self.entry_form.show_password = true;
                                    }
                                }
                            });
                        });
                        ui.horizontal(|ui| {
                            ui.add(
                                TextEdit::singleline(&mut *self.entry_form.password)
                                    .password(!self.entry_form.show_password)
                                    .desired_width(ui.available_width() - 88.0),
                            );
                            if ui
                                .button(if self.entry_form.show_password {
                                    "Verbergen"
                                } else {
                                    "Zeigen"
                                })
                                .clicked()
                            {
                                self.entry_form.show_password = !self.entry_form.show_password;
                            }
                        });

                        ui.label("Website / URL (optional)");
                        ui.add(
                            TextEdit::singleline(&mut self.entry_form.url)
                                .desired_width(f32::INFINITY)
                                .hint_text("https://..."),
                        );

                        ui.label("Tags (kommagetrennt, optional)");
                        ui.add(
                            TextEdit::singleline(&mut self.entry_form.tags)
                                .desired_width(f32::INFINITY)
                                .hint_text("arbeit, finanzen"),
                        );

                        ui.label("2FA / TOTP Secret (Base32, optional)");
                        ui.add(
                            TextEdit::singleline(&mut *self.entry_form.totp_secret)
                                .password(!self.entry_form.show_password)
                                .desired_width(f32::INFINITY)
                                .hint_text("z. B. JBSWY3DPEHPK3PXP"),
                        );

                        ui.label("Notizen (optional)");
                        ui.add(
                            TextEdit::multiline(&mut *self.entry_form.notes)
                                .desired_rows(2)
                                .desired_width(f32::INFINITY),
                        );

                        ui.checkbox(&mut self.entry_form.favorite, "Als Favorit markieren");

                        if let Some(ref err) = self.entry_form.error {
                            ui.label(RichText::new(err).color(DANGER));
                        }

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Abbrechen").clicked() {
                                self.entry_form.clear();
                                self.modal = ModalKind::None;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(primary_button("Speichern")).clicked() {
                                    self.save_entry_form(editing_index);
                                }
                            });
                        });
                    });
            }
            ModalKind::Generator => {
                egui::Window::new("Passwort-Generator (CSPRNG)")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .fixed_size(Vec2::new(470.0, 290.0))
                    .show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .selectable_label(!self.generator.diceware, "Zufallspasswort")
                                .clicked()
                            {
                                self.generator.diceware = false;
                                self.generator.regenerate();
                            }
                            if ui
                                .selectable_label(self.generator.diceware, "EFF-Diceware-Passphrase")
                                .clicked()
                            {
                                self.generator.diceware = true;
                                self.generator.regenerate();
                            }
                        });

                        ui.add_space(8.0);
                        if self.generator.diceware {
                            let prev = self.generator.words;
                            ui.add(
                                egui::Slider::new(&mut self.generator.words, 5..=12)
                                    .text("Wörter (7.776er EFF-Liste)"),
                            );
                            if self.generator.words != prev {
                                self.generator.regenerate();
                            }
                        } else {
                            let prev_len = self.generator.length;
                            ui.add(
                                egui::Slider::new(&mut self.generator.length, 12..=64)
                                    .text("Länge"),
                            );
                            let mut changed = self.generator.length != prev_len;
                            ui.horizontal(|ui| {
                                changed |= ui.checkbox(&mut self.generator.lowercase, "a-z").changed();
                                changed |= ui.checkbox(&mut self.generator.uppercase, "A-Z").changed();
                                changed |= ui.checkbox(&mut self.generator.digits, "0-9").changed();
                                changed |= ui.checkbox(&mut self.generator.symbols, "!@#").changed();
                            });
                            if !self.generator.lowercase
                                && !self.generator.uppercase
                                && !self.generator.digits
                                && !self.generator.symbols
                            {
                                self.generator.lowercase = true;
                                changed = true;
                            }
                            if changed {
                                self.generator.regenerate();
                            }
                        }

                        ui.add_space(10.0);
                        card_frame().show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new(self.generator.output.as_str())
                                    .monospace()
                                    .size(16.0)
                                    .color(SUCCESS),
                            );
                        });

                        ui.add_space(10.0);
                        ui.horizontal(|ui| {
                            if ui.button("Neu würfeln").clicked() {
                                self.generator.regenerate();
                            }
                            if ui.add(primary_button("Kopieren (15s)")).clicked() {
                                let out = Zeroizing::new(self.generator.output.as_str().to_owned());
                                self.copy_to_private_clipboard("Generiertes Passwort", &out);
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("Schließen").clicked() {
                                    self.generator.clear_output();
                                    self.modal = ModalKind::None;
                                }
                            });
                        });
                    });
            }
            ModalKind::Audit => {
                egui::Window::new("Offline-Sicherheitsaudit")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .fixed_size(Vec2::new(480.0, 340.0))
                    .show(ctx, |ui| {
                        if let Some(ref rep) = self.audit_report {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(format!("Einträge: {}", rep.total_entries)).strong());
                                ui.label(
                                    RichText::new(format!("· Schwach: {}", rep.weak_entries.len()))
                                        .color(if rep.weak_entries.is_empty() { SUCCESS } else { DANGER }),
                                );
                                ui.label(
                                    RichText::new(format!("· Doppelt: {}", rep.duplicate_groups.len()))
                                        .color(if rep.duplicate_groups.is_empty() { SUCCESS } else { WARNING }),
                                );
                                ui.label(
                                    RichText::new(format!("· Alt (>180d): {}", rep.old_entries.len()))
                                        .color(if rep.old_entries.is_empty() { SUCCESS } else { WARNING }),
                                );
                            });
                            ui.separator();
                            ScrollArea::vertical().max_height(210.0).show(ui, |ui| {
                                if !rep.has_issues() {
                                    ui.add_space(16.0);
                                    ui.label(
                                        RichText::new("Alles sauber! Keine schwachen, doppelten oder veralteten Passwörter gefunden.")
                                            .color(SUCCESS),
                                    );
                                }
                                for w in &rep.weak_entries {
                                    ui.label(
                                        RichText::new(format!(
                                            "[SCHWACH] {} (Score {}/4, Länge {})",
                                            w.title, w.score, w.length
                                        ))
                                        .color(DANGER),
                                    );
                                }
                                for g in &rep.duplicate_groups {
                                    ui.label(
                                        RichText::new(format!(
                                            "[DOPPELT] {}",
                                            g.titles.join(", ")
                                        ))
                                        .color(WARNING),
                                    );
                                }
                                for o in &rep.old_entries {
                                    ui.label(
                                        RichText::new(format!(
                                            "[ALT] {} ({} Tage)",
                                            o.title, o.age_days
                                        ))
                                        .color(WARNING),
                                    );
                                }
                            });
                        }
                        ui.add_space(10.0);
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            if ui.add(primary_button("Schließen")).clicked() {
                                self.modal = ModalKind::None;
                            }
                        });
                    });
            }
            ModalKind::ConfirmDelete => {
                let title = self
                    .selected_entry_index()
                    .and_then(|idx| self.vault.as_ref()?.payload().entries.get(idx))
                    .map_or_else(|| "diesen Eintrag".to_owned(), |e| format!("„{}“", e.title));
                egui::Window::new("Eintrag löschen")
                    .collapsible(false)
                    .resizable(false)
                    .anchor(egui::Align2::CENTER_CENTER, Vec2::ZERO)
                    .fixed_size(Vec2::new(380.0, 140.0))
                    .show(ctx, |ui| {
                        ui.label(format!("Möchtest du {title} wirklich löschen?"));
                        ui.label(
                            RichText::new("Die vorherige Vault-Version bleibt automatisch in .bak gesichert.")
                                .small()
                                .color(TEXT_MUTED),
                        );
                        ui.add_space(14.0);
                        ui.horizontal(|ui| {
                            if ui.button("Abbrechen").clicked() {
                                self.modal = ModalKind::None;
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(danger_button("Endgültig löschen")).clicked() {
                                    self.delete_selected_entry();
                                }
                            });
                        });
                    });
            }
        }
    }
}

impl eframe::App for AegisGuiApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_worker();
        self.update_timers(ctx);

        match self.view {
            ActiveView::WelcomeCreate => self.render_welcome_create(ctx),
            ActiveView::WelcomeBackup => self.render_welcome_backup(ctx),
            ActiveView::Locked => self.render_locked(ctx),
            ActiveView::Unlocked => self.render_unlocked(ctx),
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        // Ensure all keys and copied secrets are zeroized on window close.
        self.lock_vault(None);
    }
}

fn non_empty_opt(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn main() -> eframe::Result {
    install_secure_panic_hook();

    let startup_warning = disable_core_dumps()
        .err()
        .map(|e| format!("Sicherheitswarnung: {e}"));

    let (vault_path, key_path) = parse_cli_paths();

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Aegis Vault")
            .with_inner_size([980.0, 650.0])
            .with_min_inner_size([740.0, 500.0]),
        ..Default::default()
    };

    eframe::run_native(
        "Aegis Vault",
        options,
        Box::new(move |cc| {
            apply_theme(&cc.egui_ctx);
            Ok(Box::new(AegisGuiApp::new(
                vault_path,
                key_path,
                startup_warning,
            )))
        }),
    )
}
