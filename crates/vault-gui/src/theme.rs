use eframe::egui::{self, Color32, CornerRadius, Margin, Stroke, TextStyle, Visuals};

/// Modern dark slate/sky palette inspired by clean desktop security apps.
pub const BG_MAIN: Color32 = Color32::from_rgb(15, 23, 42); // Slate 900
pub const BG_PANEL: Color32 = Color32::from_rgb(22, 31, 52); // Elevated slate
pub const BG_CARD: Color32 = Color32::from_rgb(30, 41, 59); // Slate 800
pub const BG_CARD_HOVER: Color32 = Color32::from_rgb(41, 55, 78);
pub const BG_SELECTED: Color32 = Color32::from_rgb(26, 62, 96);
pub const BORDER: Color32 = Color32::from_rgb(51, 65, 85); // Slate 700
pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249); // Slate 100
pub const TEXT_MUTED: Color32 = Color32::from_rgb(148, 163, 184); // Slate 400
pub const ACCENT: Color32 = Color32::from_rgb(56, 189, 248); // Sky 400
pub const ACCENT_BTN: Color32 = Color32::from_rgb(2, 132, 199); // Sky 600
pub const SUCCESS: Color32 = Color32::from_rgb(34, 197, 94); // Green 500
pub const WARNING: Color32 = Color32::from_rgb(245, 158, 11); // Amber 500
pub const DANGER: Color32 = Color32::from_rgb(239, 68, 68); // Red 500

/// Applies the Aegis Vault dark visual theme and clean typography spacing.
pub fn apply_theme(ctx: &egui::Context) {
    let mut visuals = Visuals::dark();
    visuals.window_fill = BG_PANEL;
    visuals.panel_fill = BG_MAIN;
    visuals.extreme_bg_color = Color32::from_rgb(11, 18, 34);
    visuals.faint_bg_color = BG_CARD;
    visuals.override_text_color = Some(TEXT_PRIMARY);

    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.corner_radius = CornerRadius::same(8);

    visuals.widgets.inactive.bg_fill = BG_CARD;
    visuals.widgets.inactive.weak_bg_fill = BG_CARD;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(8);

    visuals.widgets.hovered.bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_CARD_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(8);

    visuals.widgets.active.bg_fill = BG_SELECTED;
    visuals.widgets.active.weak_bg_fill = BG_SELECTED;
    visuals.widgets.active.bg_stroke = Stroke::new(1.5_f32, ACCENT);
    visuals.widgets.active.corner_radius = CornerRadius::same(8);

    visuals.selection.bg_fill = ACCENT_BTN;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.window_corner_radius = CornerRadius::same(12);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);

    ctx.set_visuals(visuals);

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(10.0, 10.0);
    style.spacing.button_padding = egui::vec2(14.0, 8.0);
    style.spacing.window_margin = Margin::same(18);
    style.text_styles.insert(
        TextStyle::Heading,
        egui::FontId::new(22.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Body,
        egui::FontId::new(14.5, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Button,
        egui::FontId::new(14.0, egui::FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        egui::FontId::new(14.5, egui::FontFamily::Monospace),
    );
    ctx.set_style(style);
}

/// Returns a styled primary action button.
pub fn primary_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(label).color(Color32::WHITE).strong())
        .fill(ACCENT_BTN)
        .stroke(Stroke::new(1.0_f32, ACCENT))
        .corner_radius(CornerRadius::same(8))
}

/// Returns a styled danger button (for destructive confirmation actions).
pub fn danger_button(label: &str) -> egui::Button<'_> {
    egui::Button::new(egui::RichText::new(label).color(Color32::WHITE).strong())
        .fill(Color32::from_rgb(185, 28, 28))
        .stroke(Stroke::new(1.0_f32, DANGER))
        .corner_radius(CornerRadius::same(8))
}

/// Returns a clean rounded card frame.
pub fn card_frame() -> egui::Frame {
    egui::Frame::new()
        .fill(BG_CARD)
        .stroke(Stroke::new(1.0_f32, BORDER))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(16))
}
