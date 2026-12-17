use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};
use vault_core::audit::DEFAULT_MAX_PASSWORD_AGE_DAYS;
use vault_core::model::current_unix_timestamp;
use vault_core::{
    audit_vault, generate_diceware_passphrase, generate_password, generate_totp_code,
    load_secret_key_file, load_vault_file, save_vault_atomic, AuditReport, BruteForceGuard,
    GeneratorOptions, MasterPassword, SecretKey, UnlockedVault, VaultEntry, VaultError,
    DEFAULT_AUTO_LOCK_SECS,
};
use vault_os::{ClipboardGuard, DEFAULT_CLIPBOARD_CLEAR_SECS};
use zeroize::{Zeroize, Zeroizing};

enum Screen {
    Locked,
    Main,
    AddEntry,
    Generator,
    Audit,
    Help,
    ConfirmDelete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AddField {
    Title,
    Username,
    Password,
    Url,
    Tags,
}

struct AddForm {
    active_field: AddField,
    title: String,
    username: String,
    password: Zeroizing<String>,
    url: String,
    tags: String,
}

impl AddForm {
    fn new() -> Self {
        Self {
            active_field: AddField::Title,
            title: String::new(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            url: String::new(),
            tags: String::new(),
        }
    }

    fn clear(&mut self) {
        self.active_field = AddField::Title;
        self.title.clear();
        self.username.clear();
        self.password.zeroize();
        self.url.clear();
        self.tags.clear();
    }
}

#[allow(clippy::struct_excessive_bools)]
struct TuiApp<'a> {
    vault_path: &'a Path,
    key_file: Option<&'a Path>,
    screen: Screen,
    vault: Option<UnlockedVault>,
    password_input: Zeroizing<String>,
    secret_key_input: Zeroizing<String>,
    entering_secret_key: bool,
    status_message: String,
    search_mode: bool,
    search_query: String,
    favorites_only: bool,
    reveal_password: bool,
    list_state: ListState,
    last_activity: Instant,
    auto_lock_secs: u64,
    clipboard_guard: Option<ClipboardGuard>,
    add_form: AddForm,
    gen_output: Zeroizing<String>,
    gen_diceware: bool,
    audit_report: Option<AuditReport>,
}

impl<'a> TuiApp<'a> {
    fn new(vault_path: &'a Path, key_file: Option<&'a Path>) -> Self {
        let has_key_file = key_file.is_some_and(Path::exists);
        Self {
            vault_path,
            key_file,
            screen: Screen::Locked,
            vault: None,
            password_input: Zeroizing::new(String::new()),
            secret_key_input: Zeroizing::new(String::new()),
            entering_secret_key: false,
            status_message: if has_key_file {
                "Enter Master Password to unlock vault.".to_owned()
            } else {
                "Tab to switch between Master Password and 128-bit Secret Key.".to_owned()
            },
            search_mode: false,
            search_query: String::new(),
            favorites_only: false,
            reveal_password: false,
            list_state: ListState::default(),
            last_activity: Instant::now(),
            auto_lock_secs: DEFAULT_AUTO_LOCK_SECS,
            clipboard_guard: None,
            add_form: AddForm::new(),
            gen_output: Zeroizing::new(String::new()),
            gen_diceware: false,
            audit_report: None,
        }
    }

    fn set_status(&mut self, msg: &str) {
        msg.clone_into(&mut self.status_message);
    }

    fn lock_now(&mut self, reason: &str) {
        self.vault = None; // Zeroizes VaultKey + VaultPayload immediately!
        self.reveal_password = false;
        self.search_mode = false;
        self.search_query.clear();
        self.password_input.zeroize();
        self.add_form.clear();
        self.gen_output.zeroize();
        self.audit_report = None;
        if let Some(guard) = self.clipboard_guard.take() {
            let _ = guard.clear_now();
        }
        self.screen = Screen::Locked;
        self.set_status(reason);
    }

    fn check_auto_lock(&mut self) {
        if self.vault.is_some()
            && self.auto_lock_secs > 0
            && self.last_activity.elapsed() >= Duration::from_secs(self.auto_lock_secs)
        {
            self.lock_now("Auto-locked due to inactivity; keys zeroized.");
        }
    }

    fn filtered_indices(&self) -> Vec<usize> {
        let Some(ref v) = self.vault else {
            return Vec::new();
        };
        v.payload()
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| e.matches(&self.search_query, None, self.favorites_only))
            .map(|(idx, _)| idx)
            .collect()
    }

    fn selected_entry(&self) -> Option<&VaultEntry> {
        let v = self.vault.as_ref()?;
        let indices = self.filtered_indices();
        let pos = self.list_state.selected()?;
        let actual_idx = *indices.get(pos)?;
        v.payload().entries.get(actual_idx)
    }

    fn attempt_unlock(&mut self) {
        let mut bf = match BruteForceGuard::load_for_vault(self.vault_path) {
            Ok(g) => g,
            Err(e) => {
                self.status_message = format!("Lockstate error: {e}");
                return;
            }
        };
        if let Err(e) = bf.check_allowed() {
            self.status_message = e.to_string();
            self.password_input.zeroize();
            return;
        }

        let vault_file = match load_vault_file(self.vault_path) {
            Ok(f) => f,
            Err(e) => {
                self.status_message = format!("Failed to read vault: {e}");
                self.password_input.zeroize();
                return;
            }
        };

        let secret_key = if let Some((_usb_meta, usb_sk)) =
            vault_core::scan_for_matching_usb_key(&vault_file.header.vault_id)
        {
            usb_sk
        } else if let Some(kf) = self.key_file.filter(|p| p.exists()) {
            match load_secret_key_file(kf) {
                Ok(k) => k,
                Err(e) => {
                    self.status_message = format!("Secret key file error: {e}");
                    self.password_input.zeroize();
                    return;
                }
            }
        } else {
            match SecretKey::parse_formatted(&self.secret_key_input) {
                Ok(k) => k,
                Err(e) => {
                    self.status_message = format!("Invalid Secret Key: {e}");
                    return;
                }
            }
        };

        let mp = MasterPassword::new(self.password_input.as_str().to_owned());
        self.password_input.zeroize();

        match UnlockedVault::open(&vault_file, &mp, &secret_key) {
            Ok(unlocked) => {
                let _ = bf.record_success();
                self.secret_key_input.zeroize();
                self.auto_lock_secs = unlocked.payload().metadata.auto_lock_secs;
                let warn = unlocked.lock_warnings().first().cloned();
                let count = unlocked.payload().entries.len();
                self.vault = Some(unlocked);
                self.screen = Screen::Main;
                self.last_activity = Instant::now();
                if count > 0 {
                    self.list_state.select(Some(0));
                }
                self.status_message = match warn {
                    Some(w) => format!("Unlocked ({count} entries). Warning: {w}"),
                    None => format!("Vault unlocked ({count} entries). Press `?` or see footer for keys."),
                };
            }
            Err(VaultError::AuthenticationFailed) => {
                let delay = bf.record_failure().unwrap_or(0);
                self.status_message = if delay > 0 {
                    format!(
                        "Authentication failed (attempt {}). Wait {delay}s.",
                        bf.failed_attempts()
                    )
                } else {
                    "Authentication failed: wrong password or secret key.".to_owned()
                };
            }
            Err(e) => {
                self.status_message = format!("Open error: {e}");
            }
        }
    }

    fn save_new_entry(&mut self) {
        if self.add_form.title.trim().is_empty() {
            self.set_status("Title is required.");
            return;
        }
        let pw = if self.add_form.password.is_empty() {
            match generate_password(GeneratorOptions::default()) {
                Ok(p) => p,
                Err(e) => {
                    self.status_message = format!("Generator error: {e}");
                    return;
                }
            }
        } else {
            Zeroizing::new(self.add_form.password.as_str().to_owned())
        };

        let mut entry = match VaultEntry::new(
            self.add_form.title.trim().to_owned(),
            self.add_form.username.trim().to_owned(),
            pw.as_str().to_owned(),
        ) {
            Ok(e) => e,
            Err(e) => {
                self.status_message = format!("Create entry failed: {e}");
                return;
            }
        };
        if !self.add_form.url.trim().is_empty() {
            entry.url = Some(self.add_form.url.trim().to_owned());
        }
        if !self.add_form.tags.trim().is_empty() {
            entry.tags = self
                .add_form
                .tags
                .split(',')
                .map(|t| t.trim().to_owned())
                .filter(|t| !t.is_empty())
                .collect();
        }

        if let Some(ref mut v) = self.vault {
            if let Err(e) = v.payload_mut().add_entry(entry) {
                self.status_message = format!("Add failed: {e}");
                return;
            }
            match v.seal().and_then(|f| save_vault_atomic(self.vault_path, &f)) {
                Ok(()) => {
                    let count = self.filtered_indices().len();
                    if count > 0 {
                        self.list_state.select(Some(count - 1));
                    }
                    self.add_form.clear();
                    self.screen = Screen::Main;
                    self.set_status("Entry added and vault saved atomically.");
                }
                Err(e) => {
                    self.status_message = format!("Save failed: {e}");
                }
            }
        }
    }
}

/// Launches the interactive keyboard-driven `ratatui` + `crossterm` TUI.
pub fn run_tui(vault_path: &Path, key_file: Option<&Path>) -> Result<(), VaultError> {
    if !vault_path.exists() {
        return Err(VaultError::InvalidFormat(format!(
            "vault file not found at `{}` — run `aegis-vault init` first",
            vault_path.display()
        )));
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = TuiApp::new(vault_path, key_file);
    let res = run_event_loop(&mut terminal, &mut app);

    // Ensure keys & clipboard are wiped on exit.
    app.lock_now("Exited.");

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();

    res
}

#[allow(clippy::too_many_lines)]
fn run_event_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut TuiApp<'_>,
) -> Result<(), VaultError> {
    loop {
        app.check_auto_lock();
        terminal.draw(|f| draw_ui(f, app))?;

        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        let Event::Key(key) = event::read()? else {
            continue;
        };
        if key.kind != KeyEventKind::Press {
            continue;
        }

        app.last_activity = Instant::now();

        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return Ok(());
        }

        match app.screen {
            Screen::Locked => match key.code {
                KeyCode::Esc => return Ok(()),
                KeyCode::Tab => {
                    if app.key_file.is_none_or(|p| !p.exists()) {
                        app.entering_secret_key = !app.entering_secret_key;
                    }
                }
                KeyCode::Enter => app.attempt_unlock(),
                KeyCode::Backspace => {
                    if app.entering_secret_key {
                        app.secret_key_input.pop();
                    } else {
                        app.password_input.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if app.entering_secret_key {
                        app.secret_key_input.push(c);
                    } else {
                        app.password_input.push(c);
                    }
                }
                _ => {}
            },
            Screen::Main => {
                if app.search_mode {
                    match key.code {
                        KeyCode::Esc | KeyCode::Enter => app.search_mode = false,
                        KeyCode::Backspace => {
                            app.search_query.pop();
                            app.list_state.select(Some(0));
                        }
                        KeyCode::Char(c) => {
                            app.search_query.push(c);
                            app.list_state.select(Some(0));
                        }
                        _ => {}
                    }
                    continue;
                }

                match key.code {
                    KeyCode::Char('q') => return Ok(()),
                    KeyCode::Char('l') => {
                        app.lock_now("Locked by user; keys zeroized.");
                    }
                    KeyCode::Char('/') => {
                        app.search_mode = true;
                        app.set_status("Search mode (Esc/Enter to finish).");
                    }
                    KeyCode::Char('f') => {
                        app.favorites_only = !app.favorites_only;
                        app.list_state.select(Some(0));
                        app.status_message = if app.favorites_only {
                            "Filter: favorites only.".to_owned()
                        } else {
                            "Filter: all entries.".to_owned()
                        };
                    }
                    KeyCode::Char('r') => {
                        app.reveal_password = !app.reveal_password;
                    }
                    KeyCode::Char('c') => {
                        let copied = app
                            .selected_entry()
                            .map(|e| (e.title.clone(), Zeroizing::new(e.password.clone())));
                        if let Some((title, sec)) = copied {
                            match ClipboardGuard::copy_secret(
                                &sec,
                                Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                            ) {
                                Ok(guard) => {
                                    app.clipboard_guard = Some(guard);
                                    app.status_message = format!(
                                        "Copied password for `{title}` (auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                                    );
                                }
                                Err(e) => {
                                    app.status_message = format!("Clipboard error: {e}");
                                }
                            }
                        }
                    }
                    KeyCode::Char('t') => {
                        let totp_opt = app
                            .selected_entry()
                            .map(|e| e.totp_secret.clone());
                        if let Some(maybe_secret) = totp_opt {
                            if let Some(secret) = maybe_secret {
                                let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
                                match generate_totp_code(&secret, now) {
                                    Ok((code, rem)) => {
                                        match ClipboardGuard::copy_secret(
                                            &code,
                                            Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                                        ) {
                                            Ok(guard) => {
                                                app.clipboard_guard = Some(guard);
                                                app.status_message = format!(
                                                    "Copied TOTP code ({rem}s left, auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                                                );
                                            }
                                            Err(e) => {
                                                app.status_message = format!("Clipboard error: {e}");
                                            }
                                        }
                                    }
                                    Err(e) => app.status_message = format!("TOTP error: {e}"),
                                }
                            } else {
                                app.set_status("Selected entry has no TOTP secret.");
                            }
                        }
                    }
                    KeyCode::Char('u') => {
                        let copied = app
                            .selected_entry()
                            .map(|e| (e.title.clone(), Zeroizing::new(e.username.clone())));
                        if let Some((title, user)) = copied {
                            match ClipboardGuard::copy_secret(
                                &user,
                                Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                            ) {
                                Ok(guard) => {
                                    app.clipboard_guard = Some(guard);
                                    app.status_message = format!(
                                        "Copied username for `{title}` (auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                                    );
                                }
                                Err(e) => app.status_message = format!("Clipboard error: {e}"),
                            }
                        }
                    }
                    KeyCode::Char('d') => {
                        if app.selected_entry().is_some() {
                            app.screen = Screen::ConfirmDelete;
                        }
                    }
                    KeyCode::Char('?') => {
                        app.screen = Screen::Help;
                    }
                    KeyCode::Char('a') => {
                        app.add_form.clear();
                        app.screen = Screen::AddEntry;
                    }
                    KeyCode::Char('g') => {
                        app.gen_diceware = false;
                        if let Ok(pw) = generate_password(GeneratorOptions::default()) {
                            app.gen_output = pw;
                        }
                        app.screen = Screen::Generator;
                    }
                    KeyCode::Char('A') => {
                        if let Some(ref v) = app.vault {
                            match audit_vault(v.payload(), DEFAULT_MAX_PASSWORD_AGE_DAYS) {
                                Ok(report) => {
                                    app.audit_report = Some(report);
                                    app.screen = Screen::Audit;
                                }
                                Err(e) => app.status_message = format!("Audit error: {e}"),
                            }
                        }
                    }
                    KeyCode::Down | KeyCode::Char('j') => {
                        let count = app.filtered_indices().len();
                        if count > 0 {
                            let next = app
                                .list_state
                                .selected()
                                .map_or(0, |i| (i + 1) % count);
                            app.list_state.select(Some(next));
                            app.reveal_password = false;
                        }
                    }
                    KeyCode::Up | KeyCode::Char('k') => {
                        let count = app.filtered_indices().len();
                        if count > 0 {
                            let prev = app.list_state.selected().map_or(0, |i| {
                                if i == 0 {
                                    count - 1
                                } else {
                                    i - 1
                                }
                            });
                            app.list_state.select(Some(prev));
                            app.reveal_password = false;
                        }
                    }
                    _ => {}
                }
            }
            Screen::AddEntry => match key.code {
                KeyCode::Esc => {
                    app.add_form.clear();
                    app.screen = Screen::Main;
                }
                KeyCode::Tab => {
                    app.add_form.active_field = match app.add_form.active_field {
                        AddField::Title => AddField::Username,
                        AddField::Username => AddField::Password,
                        AddField::Password => AddField::Url,
                        AddField::Url => AddField::Tags,
                        AddField::Tags => AddField::Title,
                    };
                }
                KeyCode::Enter => app.save_new_entry(),
                KeyCode::Backspace => match app.add_form.active_field {
                    AddField::Title => {
                        app.add_form.title.pop();
                    }
                    AddField::Username => {
                        app.add_form.username.pop();
                    }
                    AddField::Password => {
                        app.add_form.password.pop();
                    }
                    AddField::Url => {
                        app.add_form.url.pop();
                    }
                    AddField::Tags => {
                        app.add_form.tags.pop();
                    }
                },
                KeyCode::Char(c) => match app.add_form.active_field {
                    AddField::Title => app.add_form.title.push(c),
                    AddField::Username => app.add_form.username.push(c),
                    AddField::Password => app.add_form.password.push(c),
                    AddField::Url => app.add_form.url.push(c),
                    AddField::Tags => app.add_form.tags.push(c),
                },
                _ => {}
            },
            Screen::Generator => match key.code {
                KeyCode::Esc | KeyCode::Char('q') => {
                    app.gen_output.zeroize();
                    app.screen = Screen::Main;
                }
                KeyCode::Char('d') => {
                    app.gen_diceware = !app.gen_diceware;
                    if app.gen_diceware {
                        if let Ok(p) = generate_diceware_passphrase(6, "-") {
                            app.gen_output = p;
                        }
                    } else if let Ok(p) = generate_password(GeneratorOptions::default()) {
                        app.gen_output = p;
                    }
                }
                KeyCode::Char(' ') | KeyCode::Enter => {
                    if app.gen_diceware {
                        if let Ok(p) = generate_diceware_passphrase(6, "-") {
                            app.gen_output = p;
                        }
                    } else if let Ok(p) = generate_password(GeneratorOptions::default()) {
                        app.gen_output = p;
                    }
                }
                KeyCode::Char('c') => {
                    if let Ok(guard) = ClipboardGuard::copy_secret(
                        &app.gen_output,
                        Duration::from_secs(DEFAULT_CLIPBOARD_CLEAR_SECS),
                    ) {
                        app.clipboard_guard = Some(guard);
                        app.status_message = format!(
                            "Generated secret copied (auto-clear in {DEFAULT_CLIPBOARD_CLEAR_SECS}s)."
                        );
                    }
                }
                _ => {}
            },
            Screen::Audit | Screen::Help => match key.code {
                KeyCode::Esc | KeyCode::Char('q' | '?') | KeyCode::Enter => {
                    app.screen = Screen::Main;
                }
                _ => {}
            },
            Screen::ConfirmDelete => match key.code {
                KeyCode::Char('y' | 'Y') => {
                    let target_id = app.selected_entry().map(VaultEntry::id_hex);
                    if let Some(id_hex) = target_id {
                        if let Some(ref mut v) = app.vault {
                            if v.payload_mut().delete_entry(&id_hex).is_ok() {
                                match v.seal().and_then(|f| save_vault_atomic(app.vault_path, &f)) {
                                    Ok(()) => {
                                        let count = app.filtered_indices().len();
                                        app.list_state
                                            .select(if count > 0 { Some(0) } else { None });
                                        app.set_status("Entry deleted and vault saved atomically.");
                                    }
                                    Err(e) => app.status_message = format!("Save failed: {e}"),
                                }
                            }
                        }
                    }
                    app.screen = Screen::Main;
                }
                KeyCode::Esc | KeyCode::Char('n' | 'N') => {
                    app.set_status("Delete cancelled.");
                    app.screen = Screen::Main;
                }
                _ => {}
            },
        }
    }
}

fn draw_ui(f: &mut Frame<'_>, app: &mut TuiApp<'_>) {
    match app.screen {
        Screen::Locked => draw_lock_screen(f, app),
        Screen::Main => draw_main_screen(f, app),
        Screen::AddEntry => {
            draw_main_screen(f, app);
            draw_add_modal(f, app);
        }
        Screen::Generator => {
            draw_main_screen(f, app);
            draw_generator_modal(f, app);
        }
        Screen::Audit => {
            draw_main_screen(f, app);
            draw_audit_modal(f, app);
        }
        Screen::Help => {
            draw_main_screen(f, app);
            draw_help_modal(f);
        }
        Screen::ConfirmDelete => {
            draw_main_screen(f, app);
            draw_confirm_delete_modal(f, app);
        }
    }
}

fn draw_lock_screen(f: &mut Frame<'_>, app: &TuiApp<'_>) {
    let area = centered_rect(64, 48, f.area());
    let has_key_file = app.key_file.is_some_and(Path::exists);
    let masked_pw = "•".repeat(app.password_input.chars().count());
    let masked_sk = "•".repeat(app.secret_key_input.chars().count());

    let mut lines = vec![
        Line::from(Span::styled(
            "AEGIS VAULT — ZERO-KNOWLEDGE LOCK SCREEN",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Vault: {}", app.vault_path.display())),
        Line::from(""),
        Line::from(Span::styled(
            if app.entering_secret_key {
                "  Master Password:"
            } else {
                "> Master Password:"
            },
            Style::default().fg(if app.entering_secret_key {
                Color::Gray
            } else {
                Color::Yellow
            }),
        )),
        Line::from(format!("  [{masked_pw}]")),
        Line::from(""),
    ];

    if has_key_file {
        lines.push(Line::from("  Secret Key: loaded from separate key file"));
    } else {
        lines.push(Line::from(Span::styled(
            if app.entering_secret_key {
                "> 128-bit Secret Key:"
            } else {
                "  128-bit Secret Key (Tab to edit):"
            },
            Style::default().fg(if app.entering_secret_key {
                Color::Yellow
            } else {
                Color::Gray
            }),
        )));
        lines.push(Line::from(format!("  [{masked_sk}]")));
    }

    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        app.status_message.as_str(),
        Style::default().fg(Color::LightRed),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from("Enter: Unlock | Esc: Quit"));

    let block = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Locked "),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(block, area);
}

#[allow(clippy::too_many_lines)]
fn draw_main_screen(f: &mut Frame<'_>, app: &mut TuiApp<'_>) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(3),
        ])
        .split(f.area());

    let remaining = app
        .auto_lock_secs
        .saturating_sub(app.last_activity.elapsed().as_secs());
    let header_text = format!(
        " Search: [{}] {} | Auto-Lock: {}s | Status: {}",
        app.search_query,
        if app.favorites_only { "[FAV]" } else { "" },
        remaining,
        app.status_message
    );
    let header = Paragraph::new(header_text).block(
        Block::default()
            .borders(Borders::ALL)
            .title(" Aegis Vault (Offline-First) "),
    );
    f.render_widget(header, chunks[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(42), Constraint::Percentage(58)])
        .split(chunks[1]);

    let indices = app.filtered_indices();
    let items: Vec<ListItem<'_>> = app.vault.as_ref().map_or_default(|v| {
        indices
            .iter()
            .filter_map(|&idx| v.payload().entries.get(idx))
            .map(|e| {
                let star = if e.favorite { "★ " } else { "  " };
                ListItem::new(format!("{star}{} ({})", e.title, e.username))
            })
            .collect()
    });

    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(" Entries "))
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        );
    f.render_stateful_widget(list, body[0], &mut app.list_state);

    let detail_lines = if let Some(entry) = app.selected_entry() {
        let pw_display = if app.reveal_password {
            entry.password.clone()
        } else {
            "•••••••••••• (press 'r' to reveal, 'c' to copy)".to_owned()
        };
        let mut lines = vec![
            Line::from(format!("ID:       {}", entry.id_hex())),
            Line::from(format!("Title:    {}", entry.title)),
            Line::from(format!("Username: {}", entry.username)),
            Line::from(format!("Password: {pw_display}")),
            Line::from(format!(
                "URL:      {}",
                entry.url.as_deref().unwrap_or("-")
            )),
            Line::from(format!(
                "Tags:     {}",
                if entry.tags.is_empty() {
                    "-".to_owned()
                } else {
                    entry.tags.join(", ")
                }
            )),
            Line::from(format!("History:  {} previous password(s)", entry.history.len())),
        ];
        if let Some(secret) = &entry.totp_secret {
            let now = u64::try_from(current_unix_timestamp()).unwrap_or(0);
            if let Ok((code, rem)) = generate_totp_code(secret, now) {
                lines.push(Line::from(Span::styled(
                    format!("TOTP:     {} ({rem}s remaining — press 't' to copy)", code.as_str()),
                    Style::default().fg(Color::Green),
                )));
            }
        }
        if let Some(notes) = &entry.notes {
            lines.push(Line::from(""));
            lines.push(Line::from("Notes:"));
            lines.push(Line::from(notes.as_str()));
        }
        lines
    } else {
        vec![Line::from("No entry selected. Press 'a' to add a new entry.")]
    };

    let detail = Paragraph::new(detail_lines)
        .block(Block::default().borders(Borders::ALL).title(" Details "))
        .wrap(Wrap { trim: false });
    f.render_widget(detail, body[1]);

    let footer = Paragraph::new(
        " j/k:Move | /:Search | r:Reveal | c:CopyPW | u:CopyUser | t:TOTP | a:Add | d:Del | g:Gen | A:Audit | l:Lock | ?:Help | q:Quit ",
    )
    .block(Block::default().borders(Borders::ALL));
    f.render_widget(footer, chunks[2]);
}

fn draw_add_modal(f: &mut Frame<'_>, app: &TuiApp<'_>) {
    let area = centered_rect(65, 55, f.area());
    f.render_widget(Clear, area);

    let mark = |field: AddField| {
        if app.add_form.active_field == field {
            ">"
        } else {
            " "
        }
    };
    let pw_mask = if app.add_form.password.is_empty() {
        "(leave empty to auto-generate)".to_owned()
    } else {
        "•".repeat(app.add_form.password.chars().count())
    };

    let lines = vec![
        Line::from(format!("{} Title:    {}", mark(AddField::Title), app.add_form.title)),
        Line::from(format!("{} Username: {}", mark(AddField::Username), app.add_form.username)),
        Line::from(format!("{} Password: {pw_mask}", mark(AddField::Password))),
        Line::from(format!("{} URL:      {}", mark(AddField::Url), app.add_form.url)),
        Line::from(format!("{} Tags:     {}", mark(AddField::Tags), app.add_form.tags)),
        Line::from(""),
        Line::from("Tab: Next field | Enter: Save | Esc: Cancel"),
    ];

    let modal = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Add Entry "));
    f.render_widget(modal, area);
}

fn draw_generator_modal(f: &mut Frame<'_>, app: &TuiApp<'_>) {
    let area = centered_rect(65, 38, f.area());
    f.render_widget(Clear, area);

    let mode = if app.gen_diceware {
        "EFF Large Wordlist Diceware (6 words, ~77.5 bits)"
    } else {
        "CSPRNG Random Password (24 chars, all charsets)"
    };
    let lines = vec![
        Line::from(format!("Mode: {mode}")),
        Line::from(""),
        Line::from(Span::styled(
            app.gen_output.as_str(),
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("Space/Enter: Regenerate | d: Toggle Diceware | c: Copy(15s) | Esc: Close"),
    ];

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" CSPRNG Generator "),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn draw_audit_modal(f: &mut Frame<'_>, app: &TuiApp<'_>) {
    let area = centered_rect(70, 60, f.area());
    f.render_widget(Clear, area);

    let mut lines = Vec::new();
    if let Some(ref rep) = app.audit_report {
        lines.push(Line::from(format!(
            "Total Entries: {} | Weak: {} | Reused Groups: {} | Old (>180d): {}",
            rep.total_entries,
            rep.weak_entries.len(),
            rep.duplicate_groups.len(),
            rep.old_entries.len()
        )));
        lines.push(Line::from(""));
        for w in &rep.weak_entries {
            lines.push(Line::from(format!(
                "[WEAK] {} (score {}/4, len {})",
                w.title, w.score, w.length
            )));
        }
        for d in &rep.duplicate_groups {
            lines.push(Line::from(format!("[REUSED] {}", d.titles.join(", "))));
        }
        for o in &rep.old_entries {
            lines.push(Line::from(format!(
                "[OLD] {} ({} days)",
                o.title, o.age_days
            )));
        }
        if !rep.has_issues() {
            lines.push(Line::from(Span::styled(
                "All checked entries passed offline audit!",
                Style::default().fg(Color::Green),
            )));
        }
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Esc / Enter: Close"));

    let modal = Paragraph::new(lines)
        .block(
            Block::default()
                .borders(Borders::ALL)
                .title(" Offline Password Audit "),
        )
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn draw_help_modal(f: &mut Frame<'_>) {
    let area = centered_rect(68, 66, f.area());
    f.render_widget(Clear, area);

    let lines = vec![
        Line::from(Span::styled(
            "Keyboard Shortcuts",
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("  j / k or ↑ / ↓   Navigate entries"),
        Line::from("  /                Search entries (Esc/Enter to exit search)"),
        Line::from("  f                Toggle favorites-only filter"),
        Line::from("  r                Reveal / mask password"),
        Line::from("  c                Copy password (auto-clears after 15s)"),
        Line::from("  u                Copy username (auto-clears after 15s)"),
        Line::from("  t                Copy current RFC 6238 TOTP code"),
        Line::from("  a                Add new entry"),
        Line::from("  d                Delete selected entry (with confirmation)"),
        Line::from("  g                Open CSPRNG / EFF Diceware generator"),
        Line::from("  A                Run offline password security audit"),
        Line::from("  l                Lock vault immediately & zeroize RAM"),
        Line::from("  ?                Show / close this help"),
        Line::from("  q                Lock and quit"),
        Line::from(""),
        Line::from("Press Esc, Enter, or ? to close."),
    ];

    let modal = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Help "))
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn draw_confirm_delete_modal(f: &mut Frame<'_>, app: &TuiApp<'_>) {
    let area = centered_rect(56, 30, f.area());
    f.render_widget(Clear, area);

    let title = app.selected_entry().map_or("(none)", |e| e.title.as_str());
    let lines = vec![
        Line::from(Span::styled(
            "Confirm Permanent Deletion",
            Style::default()
                .fg(Color::LightRed)
                .add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from(format!("Delete entry `{title}`?")),
        Line::from("(Previous vault version is still saved in .bak)"),
        Line::from(""),
        Line::from("Press `y` to delete, or `n` / Esc to cancel."),
    ];

    let modal = Paragraph::new(lines)
        .block(Block::default().borders(Borders::ALL).title(" Delete "))
        .wrap(Wrap { trim: false });
    f.render_widget(modal, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(popup_layout[1])[1]
}
