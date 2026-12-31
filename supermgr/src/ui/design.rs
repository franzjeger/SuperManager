//! The shared design language: one status vocabulary, one detail-pane
//! grammar, one set of primitives every section is built from.
//!
//! # Why this module exists
//!
//! The redesign brief names the problem precisely: *"inconsistent design
//! language between screens, dead space, generic empty states, an ambiguous
//! toolbar status, undifferentiated list rows, and inconsistent primary
//! actions."* Every one of those is what happens when each screen invents its
//! own layout. So the fix is not to restyle the screens — it is to give them
//! one vocabulary and build them all from it.
//!
//! Nothing here knows about VPN profiles or SSH hosts. It knows about
//! *statuses*, *rows*, *sections* and *empty states*, and every section
//! expresses itself in those terms.
//!
//! # System tokens, not hex
//!
//! The brief ships Breeze hex values and then says, twice, to prefer the
//! platform's own tokens where they exist:
//!
//! > prefer real Breeze widgets/Kirigami components and KDE color-scheme
//! > roles over hardcoded hex values
//!
//! That instruction applies here even though the toolkit is GTK rather than
//! Qt. Every colour below is a libadwaita style class — `.success`,
//! `.warning`, `.error`, `.accent`, `.dim-label` — which resolves to a named
//! colour rather than to a literal. Hardcoding `#3daee9` would look right on
//! exactly one configuration and wrong on every other, and would stop
//! tracking the user's own accent choice.
//!
//! Naming the colour is only half of it, though, and the half that is easy to
//! get wrong: **libadwaita does not follow the GTK theme.** It ships the
//! Adwaita stylesheet and renders with it whatever `gtk-theme-name` says, so
//! on Plasma these classes resolve to Adwaita's palette and the application
//! looks like GNOME sitting in the middle of Breeze. [`super::palette`] is
//! what closes that gap: it reads the desktop's own colour scheme and
//! redefines the named colours these classes resolve through.
//!
//! # The dead-space fix
//!
//! The brief's detail pane is
//! `grid-template-columns: repeat(auto-fit, minmax(340px, 1fr))` — cards
//! reflow into as many columns as fit. That is the single change that stops
//! a 1900px window showing one narrow strip of content and an acre of
//! nothing. [`reflowing_columns`] is that rule.

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;

// ---------------------------------------------------------------------------
// Icon names
// ---------------------------------------------------------------------------

/// Icon names, as fallback chains rather than as single names.
///
/// # Why a chain and not a name
///
/// Adwaita and Breeze barely overlap on these. Measured against both themes,
/// Adwaita has `network-vpn-symbolic` and not `network-vpn`; Breeze has
/// `network-vpn` and not `network-vpn-symbolic`. The same holds for the
/// terminal, the display, the shield, the notification bell and half a dozen
/// others: Breeze ships the plain names from the icon-naming spec, Adwaita
/// ships the `-symbolic` variants.
///
/// Asking for one name therefore works on one desktop and renders GTK's
/// broken-image placeholder on the other — a red-bordered box, which is what
/// the VPN list and the notification button looked like on Plasma. Asking for
/// a chain works on both.
pub mod icons {
    /// A tunnel, up.
    pub const VPN: &[&str] = &["network-vpn-symbolic", "network-vpn"];
    /// A tunnel, down.
    pub const VPN_OFF: &[&str] = &["network-vpn-disabled-symbolic", "network-disconnect"];
    /// The notification bell.
    pub const NOTIFICATIONS: &[&str] =
        &["preferences-system-notifications-symbolic", "notifications"];
    /// A terminal.
    pub const TERMINAL: &[&str] = &["utilities-terminal-symbolic", "utilities-terminal"];
    /// A screen, for RDP and VNC.
    pub const DISPLAY: &[&str] = &["video-display-symbolic", "video-display"];
    /// Security and compliance.
    pub const SHIELD: &[&str] = &["security-high-symbolic", "security-high"];
    /// Reachability, for a connection test.
    pub const CONNECTIVITY: &[&str] = &["network-transmit-receive-symbolic", "network-connect"];
    /// A plug-in or third-party integration.
    pub const INTEGRATION: &[&str] = &["application-x-addon-symbolic", "applications-other"];
    /// A host.
    pub const HOST: &[&str] = &["computer-symbolic", "computer"];
    /// An appliance.
    pub const APPLIANCE: &[&str] = &["network-server-symbolic", "network-server"];
    /// A wireless device.
    pub const WIRELESS: &[&str] = &["network-wireless-symbolic", "network-wireless"];
    /// A Tailscale-style mesh.
    pub const MESH: &[&str] = &["network-workgroup-symbolic", "network-workgroup"];
    /// Search and discovery.
    pub const SEARCH: &[&str] = &["system-search-symbolic", "system-search"];
    /// The fleet grid.
    pub const GRID: &[&str] = &["view-grid-symbolic", "view-grid"];
    /// A key or secret.
    pub const KEY: &[&str] = &["dialog-password-symbolic", "dialog-password"];

    /// Every chain, for the test that guards them.
    #[cfg(test)]
    pub const ALL: &[&[&str]] = &[
        VPN,
        VPN_OFF,
        NOTIFICATIONS,
        TERMINAL,
        DISPLAY,
        SHIELD,
        CONNECTIVITY,
        INTEGRATION,
        HOST,
        APPLIANCE,
        WIRELESS,
        MESH,
        SEARCH,
        GRID,
        KEY,
    ];
}

/// The first name in `candidates` the running icon theme actually has.
///
/// Falls back to the last entry, so the result is always a name rather than
/// an empty string — a missing icon should look like the wrong picture, not
/// like a layout fault.
#[must_use]
pub fn icon_name(candidates: &[&'static str]) -> &'static str {
    let last = candidates.last().copied().unwrap_or("image-missing");
    let Some(display) = gtk4::gdk::Display::default() else {
        return last;
    };
    let theme = gtk4::IconTheme::for_display(&display);
    candidates
        .iter()
        .copied()
        .find(|name| theme.has_icon(name))
        .unwrap_or(last)
}

/// An image showing the first icon in `candidates` the theme has.
#[must_use]
pub fn icon(candidates: &[&'static str]) -> gtk4::Image {
    gtk4::Image::from_icon_name(icon_name(candidates))
}

// ---------------------------------------------------------------------------
// The status vocabulary
// ---------------------------------------------------------------------------

/// The one set of states anything in this application can be in.
///
/// The brief calls this the "unified 5-state status vocabulary" and uses it
/// for VPN tunnels, SSH hosts, Tailscale peers and provisioning runs alike.
/// Having one enum rather than a string per screen is what makes a status
/// pill mean the same thing everywhere — and what stops a sixth colour being
/// invented for the seventh screen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Connected, online, reachable, succeeded.
    Connected,
    /// Deliberately not connected. Not a fault.
    Disconnected,
    /// In flight — connecting, scanning, applying.
    Connecting,
    /// Tried and failed.
    Error,
    /// Working, but not properly: partial results, stale data, warnings.
    Degraded,
    /// Never attempted, so nothing is known either way.
    Unknown,
}

impl Status {
    /// The libadwaita style class that colours this state.
    ///
    /// These follow the theme and the user's accent colour rather than
    /// naming a colour, which is what lets one build look native on both
    /// Breeze and Adwaita.
    #[must_use]
    pub fn style_class(self) -> &'static str {
        match self {
            Self::Connected => "success",
            Self::Disconnected => "dim-label",
            Self::Connecting | Self::Degraded => "warning",
            Self::Error => "error",
            Self::Unknown => "accent",
        }
    }

    /// The default label, when the caller has nothing more specific.
    ///
    /// Callers usually do have something better — "3 active", "never
    /// scanned", "handshake 4s ago" — and should pass it. This is the
    /// fallback, not the expectation.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Connected => "Connected",
            Self::Disconnected => "Disconnected",
            Self::Connecting => "Connecting…",
            Self::Error => "Error",
            Self::Degraded => "Degraded",
            Self::Unknown => "Unknown",
        }
    }

    /// Whether this state should draw attention.
    ///
    /// Used to decide whether a row deserves to be pulled to the top of a
    /// list, or whether the toolbar pill should be more than a dot. Neither
    /// "connected" nor "deliberately disconnected" is news.
    #[must_use]
    pub fn is_notable(self) -> bool {
        matches!(self, Self::Error | Self::Degraded | Self::Connecting)
    }

    /// The icon-name candidates for this state.
    ///
    /// Chains rather than names, for the reason [`icons`] gives: the two
    /// themes this application meets do not agree on which spelling exists.
    #[must_use]
    #[allow(dead_code)]
    pub fn icon_candidates(self) -> &'static [&'static str] {
        match self {
            Self::Connected => &["emblem-ok-symbolic", "dialog-ok", "emblem-ok"],
            Self::Disconnected => &["media-playback-stop-symbolic", "media-playback-stop"],
            Self::Connecting => &["content-loading-symbolic", "view-refresh"],
            Self::Error => &["dialog-error-symbolic", "dialog-error"],
            Self::Degraded => &["dialog-warning-symbolic", "dialog-warning"],
            Self::Unknown => &["dialog-question-symbolic", "dialog-question"],
        }
    }

    /// The icon name to draw for this state in the running theme.
    #[must_use]
    #[allow(dead_code)]
    pub fn icon_name(self) -> &'static str {
        icon_name(self.icon_candidates())
    }
}

/// A status pill: a luminous coloured dot and a short label.
///
/// The brief's toolbar problem was *"an ambiguous toolbar status"* — a
/// control that showed something was happening without saying what. A pill
/// always carries both a state and a count or phrase, so it can never be
/// ambiguous in that way.
#[must_use]
pub fn status_pill(status: Status, label: &str) -> gtk4::Box {
    let pill = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    pill.set_valign(gtk4::Align::Center);
    pill.add_css_class("supermgr-pill");
    pill.add_css_class(status.style_class());

    let dot = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    dot.set_valign(gtk4::Align::Center);
    dot.add_css_class("supermgr-status-dot");
    pill.append(&dot);

    let text = gtk4::Label::new(Some(label));
    text.add_css_class("caption-heading");
    pill.append(&text);

    pill.set_tooltip_text(Some(status.label()));
    pill
}

/// A compact rounded icon chip for sidebar list rows.
#[must_use]
pub fn row_icon_chip(candidates: &[&'static str], extra_class: Option<&str>) -> gtk4::Box {
    let chip = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    chip.set_halign(gtk4::Align::Center);
    chip.set_valign(gtk4::Align::Center);
    chip.add_css_class("supermgr-row-icon");
    if let Some(cls) = extra_class {
        chip.add_css_class(cls);
    }
    let img = icon(candidates);
    img.set_pixel_size(15);
    img.set_halign(gtk4::Align::Center);
    img.set_valign(gtk4::Align::Center);
    img.set_hexpand(true);
    chip.append(&img);
    chip
}

/// A minimal glowing status dot for scannable list rows.
#[must_use]
pub fn status_dot(status: Status, tooltip: &str) -> gtk4::Box {
    let dot = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    dot.set_valign(gtk4::Align::Center);
    dot.add_css_class("supermgr-status-dot");
    dot.add_css_class(status.style_class());
    dot.set_tooltip_text(Some(tooltip));
    dot
}

/// A small tinted badge, for a backend name or a role.
///
/// Deliberately not colour-coded per backend. The brief gives WireGuard its
/// own teal and OpenVPN its own red, which works in a mock where every
/// colour is chosen at once; in a themed application it means six more
/// hardcoded colours competing with the status colours that carry actual
/// meaning. The badge stays neutral so the status pill is the only coloured
/// thing in a row, and therefore the thing the eye finds.
#[must_use]
pub fn badge(text: &str) -> gtk4::Label {
    let label = gtk4::Label::new(Some(text));
    label.add_css_class("supermgr-badge");
    label.add_css_class("caption");
    label.set_valign(gtk4::Align::Center);
    label
}

// ---------------------------------------------------------------------------
// The detail-pane grammar
// ---------------------------------------------------------------------------

/// A container whose children reflow into as many columns as fit.
///
/// This is the brief's `repeat(auto-fit, minmax(340px, 1fr))`, and it is the
/// single most important rule in the redesign: it is what stops a wide
/// window from showing one column of content and a screen of emptiness.
///
/// `FlowBox` rather than a `Grid` because the column count has to follow the
/// width, not be decided up front. Selection is off — these are cards, not
/// choices.
///
/// Not homogeneous, though the name suggests it should be. `FlowBox`'s
/// homogeneous mode equalises *height* as well as width, so every card in a
/// row grows to match the tallest one — and in the single-column layout a
/// narrow window falls back to, that means every card is as tall as the
/// longest, separated by bands of empty space. Which is the dead space this
/// whole arrangement exists to remove.
#[must_use]
pub fn reflowing_columns() -> gtk4::FlowBox {
    let flow = gtk4::FlowBox::new();
    flow.set_selection_mode(gtk4::SelectionMode::None);
    flow.set_valign(gtk4::Align::Start);
    flow.set_max_children_per_line(3);
    flow.set_min_children_per_line(1);
    flow.set_column_spacing(20);
    flow.set_row_spacing(20);
    flow.set_homogeneous(false);
    flow
}

/// Put a card into a reflowing column layout.
///
/// `FlowBox` wraps each child in a `FlowBoxChild` of its own, and that
/// wrapper does not inherit its child's visibility — so hiding a card the
/// plain way leaves an empty column sitting where it was.  Binding the two
/// means `card.set_visible(false)` removes the slot as well as the contents,
/// and the remaining cards close the gap.
pub fn add_card(flow: &gtk4::FlowBox, card: &impl IsA<gtk4::Widget>) {
    let card = card.as_ref();
    card.set_size_request(280, -1);
    card.set_valign(gtk4::Align::Start);
    flow.append(card);
    if let Some(slot) = card.parent() {
        card.bind_property("visible", &slot, "visible")
            .sync_create()
            .build();
    }
}

/// The heading above a group of rows.
///
/// Small, uppercase, dimmed — the brief's "section caps". Its job is to be
/// findable when scanning and invisible when reading.
#[must_use]
pub fn section_caps(text: &str) -> gtk4::Label {
    let label = gtk4::Label::new(Some(&text.to_uppercase()));
    label.set_xalign(0.0);
    label.add_css_class("caption-heading");
    label.add_css_class("supermgr-section-label");
    label.add_css_class("dim-label");
    label.set_margin_bottom(4);
    label
}

/// One card in the detail pane: a titled group of rows.
///
/// Every card in every section is this. `PreferencesGroup` gives the
/// bordered, rounded, separated-rows look for free, and gets it from the
/// theme rather than from a stylesheet here.
#[must_use]
pub fn card(title: &str) -> adw::PreferencesGroup {
    let group = adw::PreferencesGroup::new();
    group.add_css_class("supermgr-card");
    if !title.is_empty() {
        group.set_title(title);
    }
    group
}

/// A label/value row — the brief's definition list.
///
/// Replaces the centred free-floating text the detail panes used to be made
/// of. A value that is an address, an ID or a fingerprint is monospaced and
/// selectable, because the only reason to look at one is to copy it.
///
/// Hands the value label back so the caller can update it, and binds the
/// row's visibility to the label's: a fact that has nothing to report hides
/// its own row rather than leaving a labelled blank behind.
#[must_use]
pub fn live_detail_row(label: &str, monospace: bool) -> (adw::ActionRow, gtk4::Label) {
    let row = adw::ActionRow::new();
    row.set_title(label);
    row.set_title_lines(1);

    let value_label = gtk4::Label::new(Some("\u{2014}"));
    value_label.set_selectable(true);
    value_label.set_xalign(1.0);
    value_label.add_css_class("dim-label");
    if monospace {
        value_label.add_css_class("monospace");
    }
    value_label.set_valign(gtk4::Align::Center);
    row.add_suffix(&value_label);

    value_label
        .bind_property("visible", &row, "visible")
        .sync_create()
        .build();
    (row, value_label)
}

/// A settings row wrapped around a switch that already exists.
///
/// The old detail panes put a bare label on the far left of a 1900px window
/// and its switch on the far right, with nothing in between and no hint of
/// what the setting did. This is an `AdwSwitchRow` in everything but
/// ownership: title and subtitle on the left, switch on the right, the whole
/// row toggles it — except the switch is one the caller already created and
/// already connected, so no handler has to move.
#[must_use]
pub fn toggle_row(switch: &gtk4::Switch, title: &str, subtitle: &str) -> adw::ActionRow {
    let row = adw::ActionRow::new();
    row.set_title(title);
    if !subtitle.is_empty() {
        row.set_subtitle(subtitle);
        row.set_subtitle_lines(2);
    }
    switch.set_valign(gtk4::Align::Center);
    row.add_suffix(switch);
    row.set_activatable_widget(Some(switch));
    // The switch is the thing callers already hold and already disable, so
    // it stays the source of truth: dimming it dims the whole row.
    switch
        .bind_property("sensitive", &row, "sensitive")
        .sync_create()
        .build();
    row
}

/// A row whose whole purpose is to be clicked, driving a button that already
/// exists.
///
/// The old panes rendered these as centred flat buttons — "Rename…",
/// "Rotate WireGuard Key…", "Export Profile…" — which read as labels rather
/// than as things that do something.  This keeps the button, because the
/// button is what the rest of the application connected its handler to, and
/// gives it a row to live in.
///
/// The button's `sensitive` and `visible` properties drive the row's, so
/// every existing `set_sensitive` / `set_visible` call keeps meaning exactly
/// what it meant.
#[must_use]
pub fn button_row(
    button: &gtk4::Button,
    title: &str,
    subtitle: &str,
    icon: &str,
) -> adw::ActionRow {
    let row = adw::ActionRow::new();
    row.set_title(title);
    if !subtitle.is_empty() {
        row.set_subtitle(subtitle);
        row.set_subtitle_lines(2);
    }
    if !icon.is_empty() {
        row.add_prefix(&gtk4::Image::from_icon_name(icon));
    }

    button.set_icon_name("go-next-symbolic");
    button.set_css_classes(&["flat"]);
    button.set_valign(gtk4::Align::Center);
    row.add_suffix(button);
    row.set_activatable_widget(Some(button));

    button
        .bind_property("sensitive", &row, "sensitive")
        .sync_create()
        .build();
    button
        .bind_property("visible", &row, "visible")
        .sync_create()
        .build();
    row
}

/// A [`button_row`] for something that destroys what it names.
#[must_use]
pub fn destructive_button_row(
    button: &gtk4::Button,
    title: &str,
    subtitle: &str,
    icon: &str,
) -> adw::ActionRow {
    let row = button_row(button, title, subtitle, icon);
    row.add_css_class("error");
    row
}

/// The header of a detail pane: title, status, and the actions that belong
/// to the whole object.
///
/// The brief's *"inconsistent primary actions"* problem was that each screen
/// put its main verb somewhere different. Here there is one place: the top
/// right of the header, first button, suggested-action styled. Everything
/// else is a row further down.
pub struct DetailHeader {
    /// The widget to pack at the top of the detail pane.
    pub widget: gtk4::Box,
    /// The object's name.
    pub title: gtk4::Label,
    /// Where the status pill goes; replace its child to update.
    pub status_slot: adw::Bin,
    /// Where secondary buttons go.
    pub actions: gtk4::Box,
}

impl DetailHeader {
    /// Build a detail header.
    #[must_use]
    pub fn new() -> Self {
        let widget = gtk4::Box::new(gtk4::Orientation::Horizontal, 12);
        widget.set_margin_bottom(24);
        widget.add_css_class("supermgr-detail-header");

        let left = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
        left.set_hexpand(true);
        left.set_valign(gtk4::Align::Center);

        let title = gtk4::Label::new(None);
        title.set_xalign(0.0);
        title.add_css_class("supermgr-title");
        title.set_wrap(true);
        // Selectable so a hostname or profile name can be copied, but not
        // focusable: a selectable label that takes focus selects all of its
        // text, and this one is the first focusable widget in the pane — so
        // every key you opened came up with its name highlighted blue, as
        // though you had dragged across it.
        title.set_selectable(true);
        title.set_can_focus(false);
        left.append(&title);

        let status_slot = adw::Bin::new();
        status_slot.set_halign(gtk4::Align::Start);
        left.append(&status_slot);

        widget.append(&left);

        let actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
        actions.set_valign(gtk4::Align::Center);
        widget.append(&actions);

        Self {
            widget,
            title,
            status_slot,
            actions,
        }
    }
}

/// Put a status pill in a slot, replacing whatever was there.
///
/// The slot is an [`adw::Bin`] rather than a mutable pill because a pill's
/// colour comes from a style class, and swapping classes on a live widget
/// means remembering which one was on it last. Replacing the child cannot
/// leave a stale class behind.
pub fn set_pill(slot: &adw::Bin, status: Status, label: &str) {
    slot.set_child(Some(&status_pill(status, label)));
}

impl Default for DetailHeader {
    fn default() -> Self {
        Self::new()
    }
}

/// The scrollable body of a detail pane, already padded and reflowing.
///
/// Returns the scroller to pack into the pane, and the flow box to append
/// cards to. Padding is `26px` vertical and fluid horizontal, matching the
/// brief's `26px clamp(26px, 3.5vw, 56px)` closely enough that the
/// difference is not visible; GTK has no `clamp()`, so this takes the middle
/// value and lets the reflowing columns absorb the rest.
#[must_use]
pub fn detail_body() -> (gtk4::ScrolledWindow, gtk4::Box) {
    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    content.add_css_class("supermgr-detail-body");
    content.set_margin_top(28);
    content.set_margin_bottom(28);
    content.set_margin_start(24);
    content.set_margin_end(24);

    let scroller = gtk4::ScrolledWindow::new();
    scroller.set_hscrollbar_policy(gtk4::PolicyType::Never);
    scroller.set_vexpand(true);
    scroller.set_child(Some(&content));

    (scroller, content)
}

/// A bounded workspace for overview pages, with consistent title and spacing.
pub fn workspace_body(title: &str, subtitle: &str) -> (gtk4::ScrolledWindow, gtk4::Box) {
    let (scroll, content) = detail_body();
    scroll.set_child(None::<&gtk4::Widget>);
    let clamp = adw::Clamp::builder()
        .maximum_size(1120)
        .tightening_threshold(880)
        .child(&content)
        .build();
    scroll.set_child(Some(&clamp));
    content.set_spacing(20);
    let heading = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    heading.append(
        &gtk4::Label::builder()
            .label(title)
            .xalign(0.0)
            .css_classes(["supermgr-page-title"])
            .build(),
    );
    heading.append(
        &gtk4::Label::builder()
            .label(subtitle)
            .xalign(0.0)
            .wrap(true)
            .css_classes(["dim-label"])
            .build(),
    );
    content.append(&heading);
    (scroll, content)
}

/// An explicit, private JSON export for operational reports.
pub fn export_json(
    parent: Option<&gtk4::Window>,
    name: &str,
    value: &serde_json::Value,
    tx: &std::sync::mpsc::Sender<crate::app::AppMsg>,
) {
    let bytes = match serde_json::to_vec_pretty(value) {
        Ok(bytes) => bytes,
        Err(e) => {
            tx.send(crate::app::AppMsg::OperationFailed(e.to_string()))
                .ok();
            return;
        }
    };
    let dialog = gtk4::FileDialog::builder()
        .title("Export report")
        .initial_name(name)
        .build();
    let tx = tx.clone();
    dialog.save(parent, None::<&gtk4::gio::Cancellable>, move |result| {
        if let Ok(file) = result {
            if let Some(path) = file.path() {
                if let Err(e) = crate::backup::write_private(&path, &bytes) {
                    tx.send(crate::app::AppMsg::OperationFailed(format!(
                        "Export failed: {e}"
                    )))
                    .ok();
                }
            }
        }
    });
}

// ---------------------------------------------------------------------------
// Empty states
// ---------------------------------------------------------------------------

/// An empty state that says what to do next.
///
/// The brief calls the old ones *"generic empty states"*. The difference is
/// entirely in the copy: "No profile selected" tells the operator nothing
/// they had not already worked out. Every caller of this passes a
/// description that names the next action, and usually a button that
/// performs it.
#[must_use]
pub fn empty_state(icon: &str, title: &str, description: &str) -> adw::StatusPage {
    let page = adw::StatusPage::new();
    page.set_icon_name(Some(icon));
    page.set_title(title);
    page.set_description(Some(description));
    page.set_vexpand(true);
    page.add_css_class("supermgr-empty-state");
    page
}

// ---------------------------------------------------------------------------
// Stylesheet
// ---------------------------------------------------------------------------

/// Shared proportions, elevation, and interactive polish for SuperManager.
/// Named GTK colours resolve through the Obsidian / Precision palette installed
/// alongside this stylesheet, preserving dark/light modes and desktop accents.
pub const STYLESHEET: &str = r#"
.supermgr-window {
    font-size: 13px;
    background: @window_bg_color;
    color: @window_fg_color;
}
.supermgr-window headerbar {
    min-height: 52px;
    padding: 0 10px;
    background: @headerbar_bg_color;
    box-shadow: none;
    border-bottom: 1px solid alpha(@window_fg_color, 0.06);
}
.supermgr-window headerbar button {
    border-radius: 8px;
    min-height: 32px;
    transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
}
.supermgr-window headerbar button.flat:hover {
    background: alpha(@window_fg_color, 0.08);
}
.supermgr-window headerbar button.supermgr-cta-btn,
.supermgr-window headerbar menubutton.supermgr-cta-btn > button {
    min-height: 32px;
    padding: 0 12px;
    border-radius: 8px;
    font-weight: 600;
    font-size: 12.5px;
    background: alpha(@accent_bg_color, 0.16);
    color: @accent_color;
    border: 1px solid alpha(@accent_bg_color, 0.34);
    box-shadow: 0 2px 10px alpha(@accent_bg_color, 0.14);
}
.supermgr-window headerbar button.supermgr-cta-btn:hover,
.supermgr-window headerbar menubutton.supermgr-cta-btn > button:hover {
    background: alpha(@accent_bg_color, 0.25);
    border-color: alpha(@accent_bg_color, 0.50);
}

/* Brand lockup in sidebar header */
.supermgr-sidebar-header {
    background: @sidebar_bg_color;
    border-right: 1px solid alpha(@window_fg_color, 0.06);
    border-bottom: 1px solid alpha(@window_fg_color, 0.06);
}
.supermgr-brand-icon {
    min-width: 26px;
    min-height: 26px;
    border-radius: 7px;
    background: linear-gradient(135deg, alpha(@accent_bg_color, 0.26), alpha(@accent_bg_color, 0.08));
    border: 1px solid alpha(@accent_bg_color, 0.34);
    color: @accent_color;
}
.supermgr-brand {
    font-size: 13.5px;
    font-weight: 700;
    letter-spacing: -0.2px;
}

/* Navigation rail */
.supermgr-nav {
    background: @sidebar_bg_color;
    padding: 6px 10px 14px 10px;
    border-right: 1px solid alpha(@window_fg_color, 0.06);
}
.supermgr-nav list { background: transparent; }
.supermgr-nav row {
    min-height: 36px;
    padding: 0 10px;
    margin: 2px 0;
    border-radius: 8px;
    font-weight: 500;
    color: alpha(@sidebar_fg_color, 0.78);
    border: 1px solid transparent;
    transition: background 140ms ease, color 140ms ease, border-color 140ms ease;
}
.supermgr-nav row:hover {
    background: alpha(@window_fg_color, 0.055);
    color: @window_fg_color;
}
.supermgr-nav row:selected,
.supermgr-nav row.active {
    color: @window_fg_color;
    font-weight: 600;
    background: linear-gradient(90deg, alpha(@accent_bg_color, 0.17) 0%, alpha(@accent_bg_color, 0.07) 100%);
    border-color: alpha(@accent_bg_color, 0.24);
    box-shadow: inset 3px 0 0 @accent_color;
}
.supermgr-nav row image {
    -gtk-icon-size: 16px;
    opacity: 0.65;
    transition: opacity 140ms ease, color 140ms ease;
}
.supermgr-nav row:hover image { opacity: 0.9; }
.supermgr-nav row:selected image,
.supermgr-nav row.active image {
    opacity: 1.0;
    color: @accent_color;
}
.supermgr-nav-count {
    font-size: 10.5px;
    font-weight: 600;
    padding: 1px 6px;
    border-radius: 999px;
    background: alpha(@window_fg_color, 0.06);
    color: alpha(@sidebar_fg_color, 0.62);
}
.supermgr-nav row.active .supermgr-nav-count {
    background: alpha(@accent_bg_color, 0.20);
    color: @accent_color;
}

.supermgr-section-label {
    font-size: 10px;
    letter-spacing: 1.3px;
    font-weight: 700;
    opacity: 0.48;
}

/* Split list pane */
.supermgr-list-pane {
    background: @secondary_sidebar_bg_color;
}
paned.supermgr-split > separator {
    min-width: 1px;
    background: alpha(@window_fg_color, 0.07);
    transition: background 140ms ease;
}
paned.supermgr-split > separator:hover {
    background: @accent_bg_color;
}

.supermgr-list-header {
    padding: 16px 14px 6px 16px;
}
.supermgr-list-heading {
    font-size: 17px;
    font-weight: 700;
    letter-spacing: -0.35px;
}
.supermgr-list-header button {
    min-width: 28px;
    min-height: 28px;
    padding: 4px;
    border-radius: 7px;
    opacity: 0.72;
    transition: opacity 140ms ease, background 140ms ease;
}
.supermgr-list-header button:hover {
    opacity: 1.0;
    background: alpha(@window_fg_color, 0.08);
}

.supermgr-profile-search {
    margin: 6px 12px 8px 12px;
    min-height: 36px;
    border-radius: 9px;
    background: alpha(@window_fg_color, 0.045);
    border: 1px solid alpha(@window_fg_color, 0.08);
    box-shadow: none;
    transition: border-color 140ms ease, background 140ms ease;
}
.supermgr-profile-search:focus-within {
    background: alpha(@window_fg_color, 0.065);
    border-color: alpha(@accent_bg_color, 0.55);
    box-shadow: 0 0 0 2px alpha(@accent_bg_color, 0.16);
}

/* Scannable list rows */
.supermgr-profile-list {
    padding: 4px 8px 14px 8px;
    background: transparent;
}
.supermgr-profile-list row {
    padding: 8px 8px;
    margin: 2px 0;
    border-radius: 10px;
    border: 1px solid transparent;
    transition: background 140ms ease, border-color 140ms ease;
}
.supermgr-profile-list row:hover {
    background: alpha(@window_fg_color, 0.045);
    border-color: alpha(@window_fg_color, 0.05);
}
.supermgr-profile-list row:selected {
    color: @window_fg_color;
    background: linear-gradient(90deg, alpha(@accent_bg_color, 0.15) 0%, alpha(@accent_bg_color, 0.06) 100%);
    border-color: alpha(@accent_bg_color, 0.30);
    box-shadow: inset 3px 0 0 @accent_color;
}
.supermgr-profile-list row .title {
    font-size: 13px;
    font-weight: 600;
    letter-spacing: -0.1px;
}
.supermgr-profile-list row .subtitle {
    font-size: 11.5px;
    opacity: 0.62;
}
.supermgr-profile-list row.supermgr-host-row .subtitle {
    font-family: monospace;
    font-size: 11px;
}
.supermgr-profile-list row button {
    min-width: 26px;
    min-height: 26px;
    padding: 2px;
    border-radius: 7px;
    opacity: 0.48;
    transition: opacity 140ms ease, background 140ms ease;
}
.supermgr-profile-list row:hover button,
.supermgr-profile-list row:selected button {
    opacity: 0.9;
}
.supermgr-profile-list row button:hover {
    background: alpha(@window_fg_color, 0.10);
}
.supermgr-row-icon {
    min-width: 30px;
    min-height: 30px;
    border-radius: 8px;
    background: alpha(@window_fg_color, 0.055);
    border: 1px solid alpha(@window_fg_color, 0.06);
    color: alpha(@window_fg_color, 0.82);
    transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
}
.supermgr-row-icon.dim-label image {
    opacity: 0.45;
}
.supermgr-row-icon.success {
    background: alpha(@success_bg_color, 0.16);
    border-color: alpha(@success_bg_color, 0.34);
    color: @success_color;
}
.supermgr-profile-list row:selected .supermgr-row-icon {
    background: alpha(@accent_bg_color, 0.16);
    border-color: alpha(@accent_bg_color, 0.32);
    color: @accent_color;
}

/* Status pills, dots, badges */
.supermgr-status-dot {
    min-width: 7px;
    min-height: 7px;
    border-radius: 999px;
    background: currentColor;
    box-shadow: 0 0 8px alpha(currentColor, 0.55);
}
.supermgr-pill {
    padding: 4px 10px;
    border-radius: 999px;
    background: alpha(currentColor, 0.12);
    border: 1px solid alpha(currentColor, 0.24);
    font-size: 11px;
    font-weight: 600;
}
.supermgr-profile-list row .supermgr-pill {
    padding: 2px 8px;
    font-size: 10px;
}
.supermgr-badge {
    padding: 3px 8px;
    border-radius: 6px;
    background: alpha(currentColor, 0.09);
    border: 1px solid alpha(currentColor, 0.14);
    font-size: 10.5px;
    font-weight: 600;
}

/* Detail canvas, hero header, cards, metrics */
.supermgr-page-title {
    font-size: 26px;
    font-weight: 750;
    letter-spacing: -0.7px;
}
.supermgr-title {
    font-size: 24px;
    font-weight: 700;
    letter-spacing: -0.55px;
}
.supermgr-detail-header button {
    min-height: 34px;
    padding: 4px 18px;
    border-radius: 9px;
    font-weight: 600;
}
button.suggested-action {
    border-radius: 9px;
    font-weight: 600;
    box-shadow: 0 3px 14px alpha(@accent_bg_color, 0.30);
    transition: filter 140ms ease, box-shadow 140ms ease;
}
button.suggested-action:hover {
    box-shadow: 0 4px 18px alpha(@accent_bg_color, 0.42);
}
button.destructive-action {
    border-radius: 9px;
    font-weight: 600;
    background: alpha(@destructive_bg_color, 0.16);
    color: @destructive_color;
    border: 1px solid alpha(@destructive_bg_color, 0.34);
    transition: background 140ms ease, border-color 140ms ease;
}
button.destructive-action:hover {
    background: alpha(@destructive_bg_color, 0.26);
    border-color: alpha(@destructive_bg_color, 0.50);
}

.supermgr-hero {
    padding: 22px 24px;
    background-color: @card_bg_color;
    background-image: linear-gradient(135deg, alpha(@accent_bg_color, 0.07) 0%, transparent 58%);
    border: 1px solid alpha(@window_fg_color, 0.08);
    border-radius: 16px;
    box-shadow: 0 10px 28px alpha(black, 0.22);
}
.supermgr-hero-icon {
    padding: 13px;
    border-radius: 12px;
    color: @accent_color;
    background: linear-gradient(135deg, alpha(@accent_bg_color, 0.20), alpha(@accent_bg_color, 0.07));
    border: 1px solid alpha(@accent_bg_color, 0.26);
}

.supermgr-card > box > box > label {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.4px;
    opacity: 0.72;
}
.supermgr-card list.boxed-list,
list.boxed-list {
    border-radius: 12px;
    background: @card_bg_color;
    box-shadow: 0 0 0 1px alpha(@window_fg_color, 0.075), 0 6px 20px alpha(black, 0.14);
}
.supermgr-card row,
list.boxed-list > row {
    min-height: 36px;
    transition: background 120ms ease;
}
.supermgr-card row > box.header,
list.boxed-list > row > box.header {
    min-height: 34px;
    padding-top: 2px;
    padding-bottom: 2px;
}
.supermgr-card row > box.header > box.title,
list.boxed-list > row > box.header > box.title {
    margin-top: 4px;
    margin-bottom: 4px;
}
.supermgr-card row .title,
list.boxed-list > row .title {
    font-size: 12.5px;
    font-weight: 500;
}
.supermgr-card row .subtitle,
list.boxed-list > row .subtitle {
    font-size: 11px;
    opacity: 0.66;
}
.supermgr-card row:not(:last-child),
list.boxed-list > row:not(:last-child) {
    border-bottom-color: alpha(@window_fg_color, 0.06);
}
.supermgr-card switch,
list.boxed-list switch {
    min-height: 18px;
    min-width: 34px;
}

/* Crisp, slim dropdowns and inline action buttons across all pages */
dropdown > button.toggle,
list.boxed-list > row dropdown > button.toggle {
    min-height: 24px;
    padding: 1px 9px;
    border-radius: 7px;
    font-size: 11.5px;
    font-weight: 500;
    background: alpha(@window_fg_color, 0.05);
    border: 1px solid alpha(@window_fg_color, 0.09);
    box-shadow: none;
    transition: background 140ms ease, border-color 140ms ease;
}
dropdown > button.toggle > box,
list.boxed-list > row dropdown > button.toggle > box {
    min-height: 20px;
    padding: 0;
}
dropdown > button.toggle:hover,
list.boxed-list > row dropdown > button.toggle:hover {
    background: alpha(@window_fg_color, 0.09);
    border-color: alpha(@window_fg_color, 0.16);
}
list.boxed-list > row button:not(.flat),
preferencesgroup > box > box button:not(.flat) {
    min-height: 26px;
    padding: 1px 10px;
    border-radius: 7px;
    font-size: 12px;
    font-weight: 500;
}
searchentry {
    min-height: 30px;
    border-radius: 8px;
}

.supermgr-metric {
    padding: 16px 18px;
    border-radius: 12px;
    background-color: @card_bg_color;
    border: 1px solid alpha(@window_fg_color, 0.08);
    box-shadow: 0 4px 14px alpha(black, 0.14);
}

.supermgr-chat-surface {
    background: @card_bg_color;
    border: 1px solid alpha(@window_fg_color, 0.08);
    border-radius: 14px;
}
.supermgr-chat-text, .supermgr-chat-text text { background: transparent; }

button.supermgr-prompt-chip {
    min-height: 28px;
    padding: 3px 12px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 500;
    background: alpha(@window_fg_color, 0.05);
    border: 1px solid alpha(@window_fg_color, 0.10);
    color: alpha(@window_fg_color, 0.88);
    box-shadow: none;
    transition: background 140ms ease, border-color 140ms ease, color 140ms ease;
}
button.supermgr-prompt-chip:hover {
    background: alpha(@accent_bg_color, 0.14);
    border-color: alpha(@accent_bg_color, 0.34);
    color: @accent_color;
}

.supermgr-device-card {
    background-color: @card_bg_color;
    border: 1px solid alpha(@window_fg_color, 0.08);
    border-radius: 14px;
    box-shadow: 0 6px 20px alpha(black, 0.16);
    transition: border-color 140ms ease, box-shadow 140ms ease;
}
.supermgr-device-card:hover {
    border-color: alpha(@accent_bg_color, 0.34);
    box-shadow: 0 8px 24px alpha(black, 0.24);
}
progressbar.supermgr-metric-bar > trough {
    min-height: 6px;
    border-radius: 999px;
    background: alpha(@window_fg_color, 0.09);
}
progressbar.supermgr-metric-bar > trough > progress {
    min-height: 6px;
    border-radius: 999px;
    background: @accent_bg_color;
}

.supermgr-notice {
    padding: 12px 16px;
    border-radius: 11px;
    background: alpha(currentColor, 0.08);
    border: 1px solid alpha(currentColor, 0.16);
}

.supermgr-empty-state image.icon {
    opacity: 0.35;
    margin-bottom: 6px;
}
.supermgr-empty-state .title-1 {
    font-size: 20px;
    font-weight: 700;
    letter-spacing: -0.4px;
}
.supermgr-empty-state .description {
    opacity: 0.65;
}

/* Compact, crisp modal dialogs */
dialog > contents,
dialog.floating > contents,
sheet > box {
    border-radius: 14px;
    border: 1px solid alpha(@window_fg_color, 0.11);
    box-shadow: 0 18px 48px alpha(black, 0.50);
}
dialog headerbar {
    min-height: 40px;
    padding: 0 8px;
    background: @dialog_bg_color;
    box-shadow: none;
    border-bottom: 1px solid alpha(@window_fg_color, 0.06);
}
dialog headerbar .title {
    font-size: 13px;
    font-weight: 700;
    letter-spacing: -0.15px;
}
dialog headerbar button {
    min-height: 28px;
    padding: 0 11px;
    border-radius: 7px;
    font-size: 12px;
}
dialog preferencespage > scrolledwindow > viewport > clamp > box {
    margin: 12px 14px;
}
dialog preferencesgroup > box > box > label {
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.3px;
    opacity: 0.72;
}
dialog list.boxed-list {
    border-radius: 11px;
    background: @card_bg_color;
    box-shadow: 0 0 0 1px alpha(@window_fg_color, 0.08);
}
dialog list.boxed-list row,
dialog .supermgr-card row {
    min-height: 38px;
    padding-top: 2px;
    padding-bottom: 2px;
}
dialog row .title {
    font-size: 12.5px;
    font-weight: 500;
}
dialog row .subtitle {
    font-size: 11px;
    opacity: 0.65;
}
dialog switch {
    min-height: 18px;
    min-width: 34px;
}
dialog button:not(.flat) {
    min-height: 30px;
    padding: 2px 13px;
    border-radius: 8px;
    font-size: 12.5px;
}
dialog.alert button {
    min-height: 34px;
    border-radius: 9px;
}
"#;

/// Install [`STYLESHEET`], layered over the curated Obsidian / Precision theme
/// tokens (following the desktop accent colour where available).
///
/// Both go in at `APPLICATION` priority, which is above the theme's — that is
/// what lets our `@define-color` tokens replace libadwaita's defaults cleanly.
///
/// # Panics
///
/// If there is no default display, which means there is no GUI to style and
/// nothing this function could usefully do instead.
pub fn install_stylesheet() {
    let display = gtk4::gdk::Display::default().expect("a display, since a window is being built");

    let desktop_accent = super::palette::desktop_palette().map(|p| (p.accent_bg, p.accent_fg));
    let colours = gtk4::CssProvider::new();
    let manager = adw::StyleManager::default();
    let refresh = move |manager: &adw::StyleManager, provider: &gtk4::CssProvider| {
        provider.load_from_string(&super::palette::app_theme_css(
            manager.is_dark(),
            desktop_accent,
        ));
    };
    refresh(&manager, &colours);
    let live_colours = colours.clone();
    manager.connect_dark_notify(move |manager| refresh(manager, &live_colours));
    gtk4::style_context_add_provider_for_display(
        &display,
        &colours,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );

    let provider = gtk4::CssProvider::new();
    provider.load_from_string(STYLESHEET);
    gtk4::style_context_add_provider_for_display(
        &display,
        &provider,
        gtk4::STYLE_PROVIDER_PRIORITY_APPLICATION,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    // Widget construction needs a display, which CI has not got. What is
    // worth testing here is the vocabulary itself: that the six states stay
    // distinguishable, and that nothing silently collapses two of them into
    // the same colour.

    #[test]
    fn every_status_has_a_style_class_and_a_label() {
        for status in [
            Status::Connected,
            Status::Disconnected,
            Status::Connecting,
            Status::Error,
            Status::Degraded,
            Status::Unknown,
        ] {
            assert!(!status.style_class().is_empty(), "{status:?}");
            assert!(!status.label().is_empty(), "{status:?}");
            assert!(!status.icon_name().is_empty(), "{status:?}");
        }
    }

    #[test]
    fn the_states_that_must_look_different_do() {
        // Connected, disconnected and error are the three an operator reads
        // at a glance across a list. If any two share a colour the list
        // stops being scannable, which is the problem the unified vocabulary
        // exists to fix.
        let distinct = [Status::Connected, Status::Disconnected, Status::Error];
        for (i, a) in distinct.iter().enumerate() {
            for b in &distinct[i + 1..] {
                assert_ne!(
                    a.style_class(),
                    b.style_class(),
                    "{a:?} and {b:?} render identically"
                );
            }
        }
    }

    #[test]
    fn connecting_and_degraded_share_a_colour_deliberately() {
        // Both mean "not settled yet, do not rely on this". The brief maps
        // them to the same orange. Asserted so that a later change to one of
        // them is a decision rather than a drift.
        assert_eq!(
            Status::Connecting.style_class(),
            Status::Degraded.style_class()
        );
    }

    #[test]
    fn only_the_states_worth_interrupting_for_are_notable() {
        assert!(Status::Error.is_notable());
        assert!(Status::Degraded.is_notable());
        assert!(Status::Connecting.is_notable());
        // Neither of these is news: one is working, the other was asked to
        // stop. A list that pulls them to the top has no signal left.
        assert!(!Status::Connected.is_notable());
        assert!(!Status::Disconnected.is_notable());
        assert!(!Status::Unknown.is_notable());
    }

    #[test]
    fn every_icon_has_somewhere_to_fall_back_to() {
        // Measured, not assumed: with the Breeze and Adwaita icon themes
        // both installed, ten of the names this application asked for were
        // absent from Breeze — `network-vpn-symbolic` among them, which is
        // why every VPN profile row showed GTK's broken-image placeholder on
        // Plasma. The two themes split almost cleanly: Breeze ships the plain
        // icon-naming-spec names, Adwaita ships the `-symbolic` variants.
        //
        // So a single name is the bug. Every chain needs both spellings.
        for chain in icons::ALL {
            assert!(chain.len() >= 2, "{chain:?} has no fallback");
            assert!(
                chain.iter().any(|n| n.ends_with("-symbolic")),
                "{chain:?} has no symbolic name, which Adwaita will want"
            );
            assert!(
                chain.iter().any(|n| !n.ends_with("-symbolic")),
                "{chain:?} has no plain name, which Breeze will want"
            );
        }
    }

    #[test]
    fn the_status_icons_have_fallbacks_too() {
        // The pills are drawn on every list row and in the toolbar, so a
        // missing one is the most-repeated broken image in the window.
        for status in [
            Status::Connected,
            Status::Disconnected,
            Status::Connecting,
            Status::Error,
            Status::Degraded,
            Status::Unknown,
        ] {
            let chain = status.icon_candidates();
            assert!(chain.len() >= 2, "{status:?}: {chain:?} has no fallback");
            assert!(chain.iter().any(|n| !n.ends_with("-symbolic")), "{chain:?}");
        }
    }

    #[test]
    fn an_unresolvable_icon_still_yields_a_name() {
        // Without a display there is no theme to ask, and the last candidate
        // is the answer. An empty string here would be a widget with no
        // content rather than a widget with the wrong picture, and those look
        // very different when something goes wrong.
        assert_eq!(
            icon_name(&["definitely-not-an-icon", "fallback-name"]),
            "fallback-name"
        );
        assert!(!icon_name(&[]).is_empty());
    }

    #[test]
    fn the_stylesheet_names_no_colours() {
        // The whole argument for GTK-native styling is that colour comes
        // from the theme. A hex literal here would be a hardcoded Breeze
        // value that looks wrong everywhere else and stops following the
        // user's accent.
        assert!(
            !STYLESHEET.contains('#'),
            "the stylesheet hardcodes a colour:\n{STYLESHEET}"
        );
        for named in ["rgb(", "rgba(", "red", "blue", "green"] {
            assert!(
                !STYLESHEET.contains(named),
                "the stylesheet hardcodes '{named}':\n{STYLESHEET}"
            );
        }
    }
}
