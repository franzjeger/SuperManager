//! The application shell: a navigation sidebar, and the section it shows.
//!
//! # What changed, and why
//!
//! The window used to put its sections in an `AdwViewSwitcher` in the header
//! bar — six tabs across the top, which is a pattern that works for three or
//! four destinations and stops working past that. The brief replaces it with
//! the first of its three columns:
//!
//! > | Nav sidebar | 152 pt | column 1, `List` of destinations under a
//! > "Manage" section header |
//!
//! A sidebar list has room for names, room for a count or a status dot
//! beside each name, and room to grow. A tab strip has none of those, which
//! is why the eight sections the brief asks for would not have fitted in the
//! old chrome at all.
//!
//! # The section list is not quite the brief's
//!
//! The brief names eight: Fleet, SSH, VPN, Tailscale, Compliance,
//! Provisioning, Security, Recon. This application also has **Keys** and
//! **Console**, which are working features with their own object model and
//! their own detail panes, and which the brief does not mention — its
//! prototype was drawn from the macOS variant, where they do not exist.
//!
//! Dropping a working feature because it is absent from a mock would be a
//! silent regression, so both are kept and placed where they belong: Keys
//! beside SSH, since an SSH key is managed the same way a host is, and
//! Console at the end of the operational group. Everything else follows the
//! brief's names and order.
//!
//! Dashboard becomes **Fleet**. It is the same screen — multi-vendor device
//! monitoring — under the name the brief gives it.

use gtk4::prelude::*;
use libadwaita as adw;

use super::design;

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

/// One destination in the navigation sidebar.
#[derive(Debug, Clone, Copy)]
pub struct Section {
    /// The `AdwViewStack` child name. Stable; used to switch pages.
    pub id: &'static str,
    /// What the operator sees.
    pub title: &'static str,
    /// Symbolic icon name.
    pub icon: &'static [&'static str],
    /// Whether this section has real content behind it yet.
    pub built: bool,
}

/// The sections, in the order they appear.
///
/// Two groups, as the brief has: the things you manage, and the things you
/// run against them. The split is not decoration — it is what keeps a list
/// of ten from reading as a list of ten.
pub const MANAGE: &[Section] = &[
    Section {
        id: "fleet",
        title: "Fleet",
        icon: design::icons::GRID,
        built: true,
    },
    Section {
        id: "customers",
        title: "Customers",
        icon: &["system-users-symbolic", "avatar-default-symbolic"],
        built: true,
    },
    Section {
        id: "hosts",
        title: "SSH",
        icon: design::icons::HOST,
        built: true,
    },
    Section {
        id: "keys",
        title: "Keys",
        icon: design::icons::KEY,
        built: true,
    },
    Section {
        id: "vpn",
        title: "VPN",
        icon: design::icons::VPN,
        built: true,
    },
    Section {
        id: "tailscale",
        title: "Tailscale",
        icon: design::icons::MESH,
        built: true,
    },
];

/// The operational group.
pub const OPERATE: &[Section] = &[
    Section {
        id: "provisioning",
        title: "Provisioning",
        icon: &["document-edit-symbolic", "document-edit"],
        built: true,
    },
    Section {
        id: "console",
        title: "Console",
        icon: design::icons::TERMINAL,
        built: true,
    },
    Section {
        id: "compliance",
        title: "Compliance",
        icon: &["emblem-ok-symbolic", "dialog-ok"],
        built: true,
    },
    Section {
        id: "security",
        title: "Security",
        icon: design::icons::SHIELD,
        built: true,
    },
    Section {
        id: "recon",
        title: "Recon",
        icon: design::icons::SEARCH,
        built: true,
    },
];

/// Every section, both groups.
#[must_use]
pub fn all_sections() -> Vec<Section> {
    MANAGE.iter().chain(OPERATE.iter()).copied().collect()
}

// ---------------------------------------------------------------------------
// The shell
// ---------------------------------------------------------------------------

/// The built shell and the handles the rest of the UI needs.
pub struct Shell {
    /// The widget to put in the window.
    pub widget: adw::OverlaySplitView,
    /// Where the toolbar's trailing buttons go.
    pub header_end: gtk4::Box,
    /// Where the VPN status pill goes; replace its child to update it.
    pub vpn_status: adw::Bin,
    /// Per-section right-aligned count pills in the navigation sidebar.
    pub counts: std::rc::Rc<std::collections::HashMap<&'static str, gtk4::Label>>,
}

/// Update one navigation section's live counter pill (hidden when zero).
pub fn set_nav_count(
    counts: &std::collections::HashMap<&'static str, gtk4::Label>,
    section_id: &str,
    count: usize,
) {
    if let Some(lbl) = counts.get(section_id) {
        if count == 0 {
            lbl.set_visible(false);
        } else {
            lbl.set_label(&count.to_string());
            lbl.set_visible(true);
        }
    }
}

/// Build the shell around an existing section stack.
///
/// Takes the `AdwViewStack` the sections already live in rather than
/// building one, so the sections themselves are untouched by this change —
/// the chrome around them is what moves. `content` is what actually gets
/// displayed, which is the stack plus anything wrapped around it: the
/// daemon-unavailable banner has to stay above the section, not inside it.
#[must_use]
pub fn build(stack: &adw::ViewStack, content: &impl IsA<gtk4::Widget>) -> Shell {
    // --- Nav sidebar ------------------------------------------------------

    let nav = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    nav.add_css_class("supermgr-nav");
    nav.set_margin_top(6);

    let mut rows: Vec<(gtk4::ListBox, &'static [Section])> = Vec::new();
    let mut counts: std::collections::HashMap<&'static str, gtk4::Label> =
        std::collections::HashMap::new();
    for (group_idx, (heading, group)) in [("Manage", MANAGE), ("Operate", OPERATE)]
        .into_iter()
        .enumerate()
    {
        let caps = design::section_caps(heading);
        caps.set_margin_start(10);
        caps.set_margin_top(if group_idx == 0 { 10 } else { 20 });
        caps.set_margin_bottom(6);
        nav.append(&caps);

        let list = gtk4::ListBox::new();
        list.add_css_class("navigation-sidebar");
        list.set_selection_mode(gtk4::SelectionMode::None);

        for section in group {
            let row = gtk4::ListBoxRow::new();
            let contents = gtk4::Box::new(gtk4::Orientation::Horizontal, 10);
            let icon = design::icon(section.icon);
            contents.append(&icon);
            let label = gtk4::Label::new(Some(section.title));
            label.set_xalign(0.0);
            label.set_hexpand(true);
            contents.append(&label);
            let count_lbl = gtk4::Label::new(None);
            count_lbl.add_css_class("supermgr-nav-count");
            count_lbl.add_css_class("monospace");
            count_lbl.set_valign(gtk4::Align::Center);
            count_lbl.set_visible(false);
            contents.append(&count_lbl);
            counts.insert(section.id, count_lbl);
            row.set_child(Some(&contents));
            // A section with nothing behind it says so here rather than
            // after the operator has clicked it and found an empty page.
            if !section.built {
                let tag = design::badge("Soon");
                contents.append(&tag);
            }
            list.append(&row);
        }
        nav.append(&list);
        rows.push((list, group));
    }

    // Rows stay in section order; activation explicitly opens a workspace.
    for (list, group) in &rows {
        let stack = stack.clone();
        let group: &'static [Section] = group;
        list.connect_row_activated(move |_, row| {
            let index = usize::try_from(row.index()).unwrap_or(usize::MAX);
            let Some(section) = group.get(index) else {
                return;
            };
            if stack.child_by_name(section.id).is_some() {
                stack.set_visible_child_name(section.id);
            }
        });
    }

    // Navigation follows activation, not focus/selection. Expanding the
    // sidebar after a resize can restore focus to an old row; it must never
    // switch the current workspace as a side effect.
    {
        let rows = rows.clone();
        stack.connect_visible_child_name_notify(move |stack| {
            let Some(name) = stack.visible_child_name() else {
                return;
            };
            for (list, group) in &rows {
                for (index, section) in group.iter().enumerate() {
                    if let Some(row) = list.row_at_index(index as i32) {
                        if section.id == name {
                            row.add_css_class("active");
                        } else {
                            row.remove_css_class("active");
                        }
                    }
                }
            }
        });
    }

    // Every section has to resolve to a page. A nav row that does nothing
    // when clicked is worse than a crash during development, because it
    // looks like the application is merely slow.
    for section in all_sections() {
        if stack.child_by_name(section.id).is_none() {
            tracing::error!(
                section = section.id,
                "navigation section has no page in the view stack; the row will do nothing"
            );
            debug_assert!(
                false,
                "section '{}' has no page in the view stack",
                section.id
            );
        }
    }

    stack.set_visible_child_name("vpn");
    for (list, group) in &rows {
        for (index, section) in group.iter().enumerate() {
            if section.id == "vpn" {
                if let Some(row) = list.row_at_index(index as i32) {
                    row.add_css_class("active");
                }
            }
        }
    }

    let nav_scroller = gtk4::ScrolledWindow::new();
    nav_scroller.set_hscrollbar_policy(gtk4::PolicyType::Never);
    nav_scroller.set_vexpand(true);
    nav_scroller.set_child(Some(&nav));

    // --- Sidebar chrome ---------------------------------------------------

    let sidebar_header = adw::HeaderBar::new();
    sidebar_header.add_css_class("supermgr-sidebar-header");
    sidebar_header.set_show_end_title_buttons(false);
    sidebar_header.set_show_start_title_buttons(false);
    let brand_box = gtk4::Box::new(gtk4::Orientation::Horizontal, 9);
    brand_box.set_valign(gtk4::Align::Center);
    brand_box.set_halign(gtk4::Align::Start);
    brand_box.set_margin_start(6);
    let brand_icon_wrap = gtk4::Box::new(gtk4::Orientation::Horizontal, 0);
    brand_icon_wrap.set_valign(gtk4::Align::Center);
    brand_icon_wrap.set_halign(gtk4::Align::Center);
    brand_icon_wrap.add_css_class("supermgr-brand-icon");
    let brand_icon = design::icon(design::icons::SHIELD);
    brand_icon.set_pixel_size(14);
    brand_icon.set_halign(gtk4::Align::Center);
    brand_icon.set_valign(gtk4::Align::Center);
    brand_icon.set_margin_start(5);
    brand_icon.set_margin_end(5);
    brand_icon_wrap.append(&brand_icon);
    let brand = gtk4::Label::new(Some("SuperManager"));
    brand.add_css_class("supermgr-brand");
    brand_box.append(&brand_icon_wrap);
    brand_box.append(&brand);
    sidebar_header.set_title_widget(Some(&brand_box));

    let sidebar_view = adw::ToolbarView::new();
    sidebar_view.add_top_bar(&sidebar_header);
    sidebar_view.set_content(Some(&nav_scroller));

    let sidebar_page = adw::NavigationPage::new(&sidebar_view, "SuperManager");

    // --- Content chrome ---------------------------------------------------

    let content_header = adw::HeaderBar::new();
    content_header.set_show_title(false);

    let toggle = gtk4::ToggleButton::builder()
        .icon_name("sidebar-show-symbolic")
        .tooltip_text("Show or hide navigation")
        .css_classes(["flat"])
        .active(true)
        .build();
    content_header.pack_start(&toggle);

    let vpn_status = adw::Bin::new();
    vpn_status.set_margin_start(4);
    content_header.pack_start(&vpn_status);

    let header_end = gtk4::Box::new(gtk4::Orientation::Horizontal, 6);
    content_header.pack_end(&header_end);

    let content_view = adw::ToolbarView::new();
    content_view.add_top_bar(&content_header);
    content_view.set_content(Some(content));

    let content_page = adw::NavigationPage::new(&content_view, "SuperManager");

    // --- Put it together --------------------------------------------------

    let split = adw::OverlaySplitView::builder().vexpand(true).build();
    split.set_min_sidebar_width(196.0);
    split.set_max_sidebar_width(216.0);
    split.set_sidebar(Some(&sidebar_page));
    split.set_content(Some(&content_page));

    split
        .bind_property("show-sidebar", &toggle, "active")
        .bidirectional()
        .sync_create()
        .build();
    let sidebar_control = split.clone();
    stack.connect_visible_child_name_notify(move |_| {
        if sidebar_control.is_collapsed() {
            sidebar_control.set_show_sidebar(false);
        }
    });

    Shell {
        widget: split,
        header_end,
        vpn_status,
        counts: std::rc::Rc::new(counts),
    }
}

/// A page for a section that has no implementation yet.
///
/// The brief's prototype shows a specific message for these rather than a
/// blank pane, and names what *is* built so the operator goes somewhere
/// useful instead of concluding the application is broken.
#[must_use]
pub fn placeholder(section: Section) -> gtk4::Widget {
    let page = design::empty_state(
        design::icon_name(section.icon),
        section.title,
        "This section is not built yet. SSH, Keys, VPN, Fleet, Provisioning \
         and Console are — pick one of those from the sidebar.",
    );
    page.upcast()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_section_id_is_unique() {
        // Ids address `AdwViewStack` children. A duplicate would make one
        // section unreachable, and the sidebar would silently show the wrong
        // page.
        let mut seen = std::collections::HashSet::new();
        for section in all_sections() {
            assert!(
                seen.insert(section.id),
                "duplicate section id: {}",
                section.id
            );
        }
    }

    #[test]
    fn the_briefs_sections_are_all_present() {
        // The eight the brief specifies. If one is dropped in a later edit,
        // this says so rather than letting it quietly disappear.
        let ids: Vec<&str> = all_sections().iter().map(|s| s.id).collect();
        for expected in [
            "fleet",
            "hosts",
            "vpn",
            "tailscale",
            "compliance",
            "provisioning",
            "security",
            "recon",
        ] {
            assert!(
                ids.contains(&expected),
                "the brief's '{expected}' section is missing"
            );
        }
    }

    #[test]
    fn the_features_the_brief_omits_are_kept() {
        // Keys and Console exist in this application and not in the brief,
        // whose prototype came from the macOS variant. Removing them to
        // match a mock would delete working features.
        let ids: Vec<&str> = all_sections().iter().map(|s| s.id).collect();
        assert!(ids.contains(&"keys"), "SSH key management was dropped");
        assert!(ids.contains(&"console"), "the terminal was dropped");
    }

    #[test]
    fn everything_that_exists_today_is_marked_built() {
        // These have real implementations. Marking one unbuilt would put a
        // "Soon" badge on a working screen — and worse, `ui::mod` would then
        // register a placeholder under the same id as the real page.
        //
        // `tailscale` lists the tailnet, selects exit nodes, and repairs a
        // broken stack (install, start, login) through the daemon. Every
        // control on the page is backed by a daemon method.
        let built: Vec<&str> = all_sections()
            .iter()
            .filter(|s| s.built)
            .map(|s| s.id)
            .collect();
        for id in [
            "fleet",
            "customers",
            "hosts",
            "keys",
            "vpn",
            "tailscale",
            "compliance",
            "provisioning",
            "console",
            "security",
            "recon",
        ] {
            assert!(built.contains(&id), "'{id}' exists but is marked unbuilt");
        }
    }

    #[test]
    fn every_built_section_has_a_page_under_the_same_id() {
        // This module addresses pages by id; `ui/mod.rs` registers them by
        // id. They are string literals in two different files, and when they
        // disagreed — "dashboard" there, "fleet" here — the result was a nav
        // row that did nothing whatsoever when clicked. No error, no empty
        // page, no clue.
        //
        // Comments are stripped before searching, because a scan that prose
        // can satisfy is satisfied by the comment explaining the scan.
        let source = include_str!("mod.rs");
        let registrations: String = source
            .lines()
            .map(|line| line.split("//").next().unwrap_or(""))
            .filter(|line| line.contains("view_stack.add_titled("))
            .collect::<Vec<_>>()
            .join("\n");

        for section in all_sections().iter().filter(|s| s.built) {
            assert!(
                registrations.contains(&format!("Some(\"{}\")", section.id)),
                "'{}' is marked built, but ui/mod.rs adds no view-stack page \
                 with that id — its sidebar row would do nothing",
                section.id
            );
        }
    }

    #[test]
    fn nothing_unbuilt_claims_to_work() {
        let unbuilt: Vec<&str> = all_sections()
            .iter()
            .filter(|s| !s.built)
            .map(|s| s.id)
            .collect();
        assert!(
            unbuilt.is_empty(),
            "all navigation sections now have implementations"
        );
    }
}
