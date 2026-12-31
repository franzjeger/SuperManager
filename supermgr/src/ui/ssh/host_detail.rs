//! SSH host detail panel.
//!
//! Shows the selected host's connection details, device type, and auth method.
//! Provides action buttons: Connect (terminal), Push Key, Edit, Delete.

use std::sync::mpsc;

use gtk4::prelude::*;
use libadwaita as adw;
use libadwaita::prelude::*;
use serde_json::Value;
use tracing::{error, info, warn};

use supermgr_core::dbus::DaemonProxy;
use supermgr_core::host::{AuthMethod, HostSummary, PortForward};
use supermgr_core::ssh::DeviceType;

use crate::app::AppMsg;
use crate::ui::design;

// ---------------------------------------------------------------------------
// Widget bundle
// ---------------------------------------------------------------------------

/// All the widgets in the SSH host detail panel that need updating.
#[derive(Clone)]
#[allow(dead_code)]
pub struct SshHostDetail {
    /// Outer stack: "empty" vs "detail".
    pub detail_stack: gtk4::Stack,

    pub host_label_lbl: gtk4::Label,
    pub group_badge: gtk4::Label,
    pub hostname_row: adw::ActionRow,
    pub port_row: adw::ActionRow,
    pub username_row: adw::ActionRow,
    pub device_type_row: adw::ActionRow,
    pub auth_method_row: adw::ActionRow,
    pub jump_host_row: adw::ActionRow,
    pub connection_notice: adw::Banner,
    pub connection_issue_host: std::rc::Rc<std::cell::Cell<Option<uuid::Uuid>>>,

    /// Shows the host-key fingerprint the daemon has recorded for this host,
    /// with a button to forget it. Forgetting is the documented remedy after
    /// a legitimate key rotation — without it the daemon refuses the host
    /// forever and the only escape is editing JSON as root.
    pub host_key_row: adw::ActionRow,
    pub forget_host_key_btn: gtk4::Button,

    pub connect_btn: gtk4::Button,
    pub test_btn: gtk4::Button,
    pub push_key_btn: gtk4::Button,
    pub push_key_api_btn: gtk4::Button,
    pub edit_btn: gtk4::Button,
    pub delete_btn: gtk4::Button,
    pub pin_btn: gtk4::ToggleButton,

    // RDP / VNC connect buttons (only visible when rdp_port/vnc_port is set).
    pub rdp_btn: gtk4::Button,
    pub vnc_btn: gtk4::Button,

    // UniFi set-inform button (only visible for UniFi device type).
    pub set_inform_btn: gtk4::Button,

    // FortiGate dashboard widgets (only visible for FortiGate hosts with API).
    pub fg_dashboard_group: adw::PreferencesGroup,
    pub fg_firmware_row: adw::ActionRow,
    pub fg_update_badge: gtk4::Label,
    pub fg_hostname_row: adw::ActionRow,
    pub fg_serial_row: adw::ActionRow,
    pub fg_ha_row: adw::ActionRow,
    pub fg_cpu_row: adw::ActionRow,
    pub fg_memory_row: adw::ActionRow,
    pub fg_refresh_btn: gtk4::Button,
    pub fg_backup_btn: gtk4::Button,

    // FortiGate compliance check button (only visible for FortiGate hosts).
    pub fg_compliance_btn: gtk4::Button,
    pub fg_gen_token_btn: gtk4::Button,
    pub fg_copy_token_btn: gtk4::Button,
    pub fg_api_token_row: adw::ActionRow,
    pub fg_show_token_btn: gtk4::Button,

    // Port forwards section.
    pub pf_group: adw::PreferencesGroup,
    pub pf_listbox: gtk4::ListBox,
    pub pf_add_btn: gtk4::Button,
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

/// Build the SSH host detail panel.
///
/// Returns the widget bundle and the scrollable content widget.
pub fn build_ssh_host_detail() -> (SshHostDetail, gtk4::Widget) {
    let detail_stack = gtk4::Stack::new();

    // Empty state. Says what to do next rather than restating what the
    // operator can already see.
    let empty_status = design::empty_state(
        design::icon_name(design::icons::HOST),
        "No host selected",
        "Pick a host from the list to see how it connects and what is deployed on it.",
    );
    detail_stack.add_named(&empty_status, Some("empty"));

    // --- Header -------------------------------------------------------------

    let header = design::DetailHeader::new();
    header.widget.add_css_class("supermgr-hero");
    let hero_icon = design::icon(design::icons::HOST);
    hero_icon.set_pixel_size(26);
    hero_icon.set_valign(gtk4::Align::Center);
    hero_icon.add_css_class("supermgr-hero-icon");
    header.widget.prepend(&hero_icon);
    let host_label_lbl = header.title.clone();

    // The group sits where a status pill sits in the VPN pane: under the
    // name, left-aligned. A host has no live state to report here — its
    // reachability belongs to the list, where it can be compared.
    let group_badge = design::badge("");
    group_badge.set_visible(false);
    header.status_slot.set_child(Some(&group_badge));

    // Connection details as AdwActionRows in a boxed list.
    let details_group = design::card("Connection");

    let hostname_row = adw::ActionRow::builder()
        .title("Hostname")
        .subtitle("")
        .activatable(false)
        .build();
    details_group.add(&hostname_row);

    let port_row = adw::ActionRow::builder()
        .title("Port")
        .subtitle("")
        .activatable(false)
        .build();
    details_group.add(&port_row);

    let username_row = adw::ActionRow::builder()
        .title("Username")
        .subtitle("")
        .activatable(false)
        .build();
    details_group.add(&username_row);

    let device_type_row = adw::ActionRow::builder()
        .title("Device Type")
        .subtitle("")
        .activatable(false)
        .build();
    details_group.add(&device_type_row);

    let auth_method_row = adw::ActionRow::builder()
        .title("Authentication")
        .subtitle("")
        .activatable(false)
        .build();
    details_group.add(&auth_method_row);

    let jump_host_row = adw::ActionRow::builder()
        .title("Jump Host")
        .subtitle("None")
        .activatable(false)
        .visible(false)
        .build();
    details_group.add(&jump_host_row);

    let host_key_row = adw::ActionRow::builder()
        .title("Host Key")
        .subtitle("Not yet recorded")
        .activatable(false)
        .build();
    let forget_host_key_btn = gtk4::Button::builder()
        .icon_name("edit-clear-symbolic")
        .tooltip_text("Forget the recorded host key — do this only after a deliberate rebuild or key rotation")
        .css_classes(["flat"])
        .valign(gtk4::Align::Center)
        .sensitive(false)
        .build();
    host_key_row.add_suffix(&forget_host_key_btn);
    details_group.add(&host_key_row);

    // FortiGate dashboard (hidden by default).
    let fg_dashboard_group = design::card("FortiGate");
    fg_dashboard_group.set_visible(false);

    let fg_firmware_row = adw::ActionRow::builder()
        .title("Firmware")
        .subtitle("--")
        .activatable(false)
        .build();
    let fg_update_badge = design::badge("Update available");
    fg_update_badge.add_css_class("warning");
    fg_update_badge.set_visible(false);
    fg_firmware_row.add_suffix(&fg_update_badge);
    fg_dashboard_group.add(&fg_firmware_row);

    let fg_hostname_row = adw::ActionRow::builder()
        .title("Hostname")
        .subtitle("--")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_hostname_row);

    let fg_serial_row = adw::ActionRow::builder()
        .title("Serial Number")
        .subtitle("--")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_serial_row);

    let fg_ha_row = adw::ActionRow::builder()
        .title("HA Status")
        .subtitle("--")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_ha_row);

    let fg_cpu_row = adw::ActionRow::builder()
        .title("CPU Usage")
        .subtitle("--")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_cpu_row);

    let fg_memory_row = adw::ActionRow::builder()
        .title("Memory Usage")
        .subtitle("--")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_memory_row);

    let fg_api_token_row = adw::ActionRow::builder()
        .title("API Token")
        .subtitle("••••••••")
        .activatable(false)
        .build();
    fg_dashboard_group.add(&fg_api_token_row);
    let fg_show_token_btn = gtk4::Button::builder()
        .icon_name("view-reveal-symbolic")
        .tooltip_text("Show/hide API token")
        .css_classes(["flat"])
        .build();

    let fg_btn_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .spacing(4)
        .build();
    let fg_refresh_btn = gtk4::Button::builder()
        .icon_name("view-refresh-symbolic")
        .tooltip_text("Refresh FortiGate dashboard")
        .css_classes(["flat"])
        .build();
    let fg_backup_btn = gtk4::Button::builder()
        .icon_name("document-save-symbolic")
        .tooltip_text("Backup FortiGate config")
        .css_classes(["flat"])
        .build();
    let fg_compliance_btn = gtk4::Button::builder()
        .icon_name(design::icon_name(design::icons::SHIELD))
        .tooltip_text("CIS compliance check")
        .css_classes(["flat"])
        .build();
    let fg_gen_token_btn = gtk4::Button::builder()
        .icon_name("emblem-synchronizing-symbolic")
        .tooltip_text("Generate new API token via SSH")
        .css_classes(["flat"])
        .build();
    let fg_copy_token_btn = gtk4::Button::builder()
        .icon_name("edit-copy-symbolic")
        .tooltip_text("Copy API token to clipboard")
        .css_classes(["flat"])
        .build();
    fg_btn_box.append(&fg_refresh_btn);
    fg_btn_box.append(&fg_backup_btn);
    fg_btn_box.append(&fg_compliance_btn);
    fg_btn_box.append(&fg_gen_token_btn);
    fg_btn_box.append(&fg_copy_token_btn);
    fg_btn_box.append(&fg_show_token_btn);
    fg_dashboard_group.set_header_suffix(Some(&fg_btn_box));

    // --- Actions ------------------------------------------------------------
    //
    // These used to be ten buttons in a centred row: one suggested, one
    // destructive, and eight flat ones of assorted widths that read as a
    // toolbar with no toolbar around it. The brief's *"inconsistent primary
    // actions"* complaint is precisely this — you could not tell by looking
    // which of the ten was the thing you normally do.
    //
    // Now there is one primary action, in the header, in the same place it
    // sits in every other pane; and the rest are rows in cards grouped by
    // what they are for. `design::button_row` keeps each button alive as the
    // thing that carries the handler, and binds the row's visibility and
    // sensitivity to it, so `set_visible(host.rdp_port.is_some())` and its
    // like keep working untouched.

    let pin_btn = gtk4::ToggleButton::builder()
        .icon_name("starred-symbolic")
        .tooltip_text("Pin / unpin this host")
        .css_classes(["flat"])
        .build();
    let connect_btn = gtk4::Button::builder()
        .label("Connect")
        .css_classes(["suggested-action", "pill"])
        .tooltip_text("Open SSH session in terminal")
        .build();
    header.actions.append(&pin_btn);
    header.actions.append(&connect_btn);
    let connection_notice = adw::Banner::new("");
    connection_notice.set_button_label(Some("Edit host"));

    let session_card = design::card("Session");

    let rdp_btn = gtk4::Button::builder().visible(false).build();
    session_card.add(&design::button_row(
        &rdp_btn,
        "Remote Desktop",
        "Open an RDP session on the configured port",
        design::icon_name(design::icons::DISPLAY),
    ));

    let vnc_btn = gtk4::Button::builder().visible(false).build();
    session_card.add(&design::button_row(
        &vnc_btn,
        "VNC",
        "Open a VNC session on the configured port",
        design::icon_name(design::icons::DISPLAY),
    ));

    let test_btn = gtk4::Button::new();
    session_card.add(&design::button_row(
        &test_btn,
        "Test connection",
        "Check SSH, and the API where the device has one",
        design::icon_name(design::icons::CONNECTIVITY),
    ));

    let set_inform_btn = gtk4::Button::builder().visible(false).build();
    session_card.add(&design::button_row(
        &set_inform_btn,
        "Set inform\u{2026}",
        "Adopt this UniFi device to a controller",
        design::icon_name(design::icons::MESH),
    ));

    let access_card = design::card("Access");

    let push_key_btn = gtk4::Button::new();
    access_card.add(&design::button_row(
        &push_key_btn,
        "Push key\u{2026}",
        "Append a public key to authorized_keys over SSH",
        design::icon_name(design::icons::KEY),
    ));

    let push_key_api_btn = gtk4::Button::builder().visible(false).build();
    access_card.add(&design::button_row(
        &push_key_api_btn,
        "Push key via API\u{2026}",
        "Install the key on a FortiGate admin through the REST API",
        design::icon_name(design::icons::KEY),
    ));

    let manage_card = design::card("Manage");

    let edit_btn = gtk4::Button::new();
    manage_card.add(&design::button_row(
        &edit_btn,
        "Edit\u{2026}",
        "Change the address, credentials or device type",
        "document-edit-symbolic",
    ));

    let delete_btn = gtk4::Button::new();
    manage_card.add(&design::destructive_button_row(
        &delete_btn,
        "Delete host",
        "Removes it from SuperManager. The machine itself is untouched.",
        "user-trash-symbolic",
    ));

    // Port Forwards section.
    let pf_group = design::card("Port forwards");
    let pf_add_btn = gtk4::Button::builder()
        .icon_name("list-add-symbolic")
        .tooltip_text("Add port forward")
        .css_classes(["flat"])
        .build();
    pf_group.set_header_suffix(Some(&pf_add_btn));

    let pf_listbox = gtk4::ListBox::builder()
        .selection_mode(gtk4::SelectionMode::None)
        .css_classes(["boxed-list"])
        .build();
    pf_group.add(&pf_listbox);

    // --- Assemble -----------------------------------------------------------
    //
    // Six cards reflowing into as many columns as the window is wide. This is
    // the pane where the old single-column layout hurt most: a FortiGate host
    // has connection details, a dashboard, port forwards and three groups of
    // actions, and stacking all of it vertically meant scrolling past four
    // screens of content while two-thirds of the window stayed empty.

    let (scroller, content) = design::detail_body();
    content.append(&header.widget);
    content.append(&connection_notice);

    let columns = design::reflowing_columns();
    design::add_card(&columns, &details_group);
    design::add_card(&columns, &fg_dashboard_group);
    design::add_card(&columns, &session_card);
    design::add_card(&columns, &access_card);
    design::add_card(&columns, &pf_group);
    design::add_card(&columns, &manage_card);
    content.append(&columns);

    detail_stack.add_named(&scroller, Some("detail"));
    detail_stack.set_visible_child_name("empty");

    let content_widget: gtk4::Widget = detail_stack.clone().upcast();

    let bundle = SshHostDetail {
        detail_stack,
        host_label_lbl,
        group_badge,
        hostname_row,
        port_row,
        username_row,
        device_type_row,
        auth_method_row,
        jump_host_row,
        connection_notice,
        connection_issue_host: Default::default(),
        host_key_row,
        forget_host_key_btn,
        connect_btn,
        test_btn,
        push_key_btn,
        push_key_api_btn,
        rdp_btn,
        vnc_btn,
        set_inform_btn,
        edit_btn,
        delete_btn,
        pin_btn,
        fg_dashboard_group,
        fg_firmware_row,
        fg_update_badge,
        fg_hostname_row,
        fg_serial_row,
        fg_ha_row,
        fg_cpu_row,
        fg_memory_row,
        fg_refresh_btn,
        fg_backup_btn,
        fg_compliance_btn,
        fg_gen_token_btn,
        fg_copy_token_btn,
        fg_api_token_row,
        fg_show_token_btn,
        pf_group,
        pf_listbox,
        pf_add_btn,
    };

    (bundle, content_widget)
}

// ---------------------------------------------------------------------------
// Update
// ---------------------------------------------------------------------------

/// Configuration checks only: no authentication, probes or secret reads.
pub fn connection_issue(
    host: &HostSummary,
    hosts: &[HostSummary],
    keys: &[supermgr_core::ssh::key::SshKeySummary],
) -> Option<(uuid::Uuid, String)> {
    let mut current = host;
    let mut visited = std::collections::HashSet::new();
    loop {
        if !visited.insert(current.id) {
            return Some((
                current.id,
                "The jump-host chain contains a loop. Edit the jump-host connection.".into(),
            ));
        }
        if matches!(
            current.auth_method,
            AuthMethod::Key | AuthMethod::Certificate
        ) {
            if let Some(id) = current.auth_key_id {
                if !keys.iter().any(|key| key.id == id) {
                    return Some((current.id, format!("{} uses an SSH key that no longer exists. Select an available key in Edit host.", current.label)));
                }
            }
        }
        match current.proxy_jump {
            Some(id) => match hosts.iter().find(|host| host.id == id) {
                Some(jump) => current = jump,
                None => return Some((current.id, format!("{} has a jump host that no longer exists. Edit this connection to select another host.", current.label))),
            },
            None => return None,
        }
    }
}

/// Update the host detail panel to show the given host.
pub fn update_ssh_host_detail(
    detail: &SshHostDetail,
    host: &HostSummary,
    all_hosts: &[HostSummary],
    keys: &[supermgr_core::ssh::key::SshKeySummary],
) {
    detail.host_label_lbl.set_label(&host.label);

    if host.group.is_empty() {
        detail.group_badge.set_visible(false);
    } else {
        detail.group_badge.set_label(&host.group);
        detail.group_badge.set_visible(true);
    }

    detail.hostname_row.set_subtitle(&host.hostname);
    detail.port_row.set_subtitle(&host.port.to_string());
    detail.username_row.set_subtitle(&host.username);
    detail
        .device_type_row
        .set_subtitle(&host.device_type.to_string());

    let auth_str = match host.auth_method {
        AuthMethod::Password => "Password",
        AuthMethod::Key => "Public Key",
        AuthMethod::Certificate => "Certificate",
    };
    let auth_description = if let Some(key_id) = host.auth_key_id {
        keys.iter()
            .find(|key| key.id == key_id)
            .map(|key| format!("{auth_str} · {}", key.name))
            .unwrap_or_else(|| format!("{auth_str} · Missing assigned key"))
    } else if host.auth_method == AuthMethod::Key {
        "SSH agent or local keys".into()
    } else {
        auth_str.into()
    };
    detail.auth_method_row.set_subtitle(&auth_description);
    let issue = connection_issue(host, all_hosts, keys);
    let message = issue.as_ref().map(|(_, message)| message.as_str());
    detail
        .connection_issue_host
        .set(issue.as_ref().map(|(id, _)| *id));
    detail.connection_notice.set_title(message.unwrap_or(""));
    detail.connection_notice.set_revealed(issue.is_some());
    detail.connect_btn.set_sensitive(issue.is_none());
    detail
        .connect_btn
        .set_tooltip_text(Some(message.unwrap_or("Open SSH session in terminal")));

    // Show jump host name if configured.
    if let Some(jump_id) = host.proxy_jump {
        let jump_name = all_hosts
            .iter()
            .find(|h| h.id == jump_id)
            .map(|h| format!("{} ({})", h.label, h.hostname))
            .unwrap_or_else(|| jump_id.to_string());
        detail.jump_host_row.set_subtitle(&jump_name);
        detail.jump_host_row.set_visible(true);
    } else {
        detail.jump_host_row.set_visible(false);
    }

    detail.pin_btn.set_active(host.pinned);

    // Cleared here and filled in by `apply_host_key` when the async fetch
    // lands, so a stale fingerprint from the previously selected host can't
    // linger under the new host's name.
    apply_host_key(detail, None);

    // Show FortiGate dashboard and "Push Key via API" button when applicable.
    let is_fortigate_api = host.device_type == DeviceType::Fortigate && host.has_api;
    detail.fg_dashboard_group.set_visible(is_fortigate_api);
    detail.push_key_api_btn.set_visible(is_fortigate_api);

    // Show "Set Inform" button for UniFi devices.
    detail
        .set_inform_btn
        .set_visible(host.device_type == DeviceType::UniFi);

    // Show RDP / VNC buttons when ports are configured.
    detail.rdp_btn.set_visible(host.rdp_port.is_some());
    detail.vnc_btn.set_visible(host.vnc_port.is_some());

    if is_fortigate_api {
        // Reset dashboard rows to loading placeholders.
        detail.fg_firmware_row.set_subtitle("Loading\u{2026}");
        detail.fg_update_badge.set_visible(false);
        detail.fg_hostname_row.set_subtitle("Loading\u{2026}");
        detail.fg_serial_row.set_subtitle("Loading\u{2026}");
        detail.fg_ha_row.set_subtitle("Loading\u{2026}");
        detail.fg_cpu_row.set_subtitle("Loading\u{2026}");
        detail.fg_memory_row.set_subtitle("Loading\u{2026}");
        detail.fg_api_token_row.set_subtitle("••••••••");
        detail
            .fg_show_token_btn
            .set_icon_name("view-reveal-symbolic");
    }

    // Populate port forwards listbox.
    populate_port_forwards_list(
        &detail.pf_listbox,
        &host.port_forwards,
        None,
        None,
        None,
        None,
    );

    detail.detail_stack.set_visible_child_name("detail");
}

// ---------------------------------------------------------------------------
// Port forwards helpers
// ---------------------------------------------------------------------------

/// Populate the port forwards listbox with saved entries.
///
/// `active_ids` is a set of forward_ids currently active (from daemon), keyed
/// by `"local_port:remote_host:remote_port"` → `forward_id`.
pub fn populate_port_forwards_list(
    listbox: &gtk4::ListBox,
    forwards: &[PortForward],
    active_map: Option<&std::collections::HashMap<String, String>>,
    host_id: Option<&str>,
    rt: Option<&tokio::runtime::Handle>,
    tx: Option<&mpsc::Sender<AppMsg>>,
) {
    // Remove all existing rows.
    while let Some(child) = listbox.first_child() {
        listbox.remove(&child);
    }

    if forwards.is_empty() {
        let placeholder = adw::ActionRow::builder()
            .title("No port forwards configured")
            .activatable(false)
            .build();
        placeholder.add_css_class("dim-label");
        listbox.append(&placeholder);
        return;
    }

    for pf in forwards {
        let key = format!("{}:{}:{}", pf.local_port, pf.remote_host, pf.remote_port);
        let active_fwd_id = active_map.and_then(|m| m.get(&key));
        let is_active = active_fwd_id.is_some();

        let title = if let Some(ref desc) = pf.description {
            format!(
                "{desc}  (:{} \u{2192} {}:{})",
                pf.local_port, pf.remote_host, pf.remote_port
            )
        } else {
            format!(
                ":{} \u{2192} {}:{}",
                pf.local_port, pf.remote_host, pf.remote_port
            )
        };

        let row = adw::ActionRow::builder()
            .title(&title)
            .activatable(false)
            .build();

        // Status dot.
        let dot = gtk4::Label::builder()
            .label(if is_active { "\u{25cf}" } else { "\u{25cb}" })
            .tooltip_text(if is_active { "Active" } else { "Stopped" })
            .build();
        if is_active {
            dot.add_css_class("success");
        } else {
            dot.add_css_class("dim-label");
        }
        row.add_prefix(&dot);

        // Start/Stop button.
        if let (Some(rt), Some(tx)) = (rt, tx) {
            if let Some(fwd_id) = active_fwd_id.cloned() {
                let stop_btn = gtk4::Button::builder()
                    .icon_name("media-playback-stop-symbolic")
                    .tooltip_text("Stop tunnel")
                    .css_classes(["flat", "circular"])
                    .valign(gtk4::Align::Center)
                    .build();
                let tx = tx.clone();
                let rt = rt.clone();
                stop_btn.connect_clicked(move |btn| {
                    btn.set_sensitive(false);
                    let fwd_id = fwd_id.clone();
                    let tx = tx.clone();
                    rt.spawn(async move {
                        match crate::dbus_client::dbus_ssh_stop_port_forward(fwd_id).await {
                            Ok(()) => {
                                if let Ok(json) =
                                    crate::dbus_client::dbus_ssh_list_port_forwards().await
                                {
                                    let _ = tx.send(AppMsg::PortForwardsRefreshed(json));
                                }
                                let _ = tx.send(AppMsg::ShowToast("Tunnel stopped".to_string()));
                            }
                            Err(e) => {
                                let _ =
                                    tx.send(AppMsg::OperationFailed(format!("stop tunnel: {e}")));
                            }
                        }
                    });
                });
                row.add_suffix(&stop_btn);
            } else if let Some(host_id) = host_id {
                let start_btn = gtk4::Button::builder()
                    .icon_name("media-playback-start-symbolic")
                    .tooltip_text("Start tunnel")
                    .css_classes(["flat", "circular"])
                    .valign(gtk4::Align::Center)
                    .build();
                let host_id = host_id.to_owned();
                let local_port = pf.local_port;
                let remote_host = pf.remote_host.clone();
                let remote_port = pf.remote_port;
                let tx = tx.clone();
                let rt = rt.clone();
                start_btn.connect_clicked(move |btn| {
                    btn.set_sensitive(false);
                    let host_id = host_id.clone();
                    let remote_host = remote_host.clone();
                    let tx = tx.clone();
                    rt.spawn(async move {
                        match crate::dbus_client::dbus_ssh_start_port_forward(
                            host_id,
                            local_port,
                            remote_host,
                            remote_port,
                        )
                        .await
                        {
                            Ok(_fwd_id) => {
                                if let Ok(json) =
                                    crate::dbus_client::dbus_ssh_list_port_forwards().await
                                {
                                    let _ = tx.send(AppMsg::PortForwardsRefreshed(json));
                                }
                                let _ = tx.send(AppMsg::ShowToast("Tunnel started".to_string()));
                            }
                            Err(e) => {
                                let _ =
                                    tx.send(AppMsg::OperationFailed(format!("start tunnel: {e}")));
                            }
                        }
                    });
                });
                row.add_suffix(&start_btn);
            }
        }

        // Store the forward key as widget name for later use.
        row.set_widget_name(&key);

        listbox.append(&row);
    }
}

// ---------------------------------------------------------------------------
// Add Port Forward dialog
// ---------------------------------------------------------------------------

/// Show the "Add Port Forward" dialog.
///
/// On submit, saves the forward to the host's `port_forwards` list via
/// `update_host` and sends `SshHostsRefreshed`.
pub fn show_add_port_forward_dialog(
    window: &adw::ApplicationWindow,
    host: &HostSummary,
    rt: &tokio::runtime::Handle,
    tx: &mpsc::Sender<AppMsg>,
) {
    use std::rc::Rc;

    let dialog = adw::Dialog::builder()
        .title("Add Port Forward")
        .content_width(400)
        .build();

    let local_port_row = adw::EntryRow::builder().title("Local port").build();
    let remote_host_row = adw::EntryRow::builder()
        .title("Remote host")
        .text("127.0.0.1")
        .build();
    let remote_port_row = adw::EntryRow::builder().title("Remote port").build();
    let desc_row = adw::EntryRow::builder()
        .title("Description (optional)")
        .build();

    let group = adw::PreferencesGroup::new();
    group.add(&local_port_row);
    group.add(&remote_host_row);
    group.add(&remote_port_row);
    group.add(&desc_row);

    let cancel_btn = gtk4::Button::builder().label("Cancel").build();
    let add_btn = gtk4::Button::builder()
        .label("Add")
        .css_classes(["suggested-action"])
        .sensitive(false)
        .build();

    let header = adw::HeaderBar::new();
    header.pack_start(&cancel_btn);
    header.pack_end(&add_btn);
    header.set_show_end_title_buttons(false);
    header.set_show_start_title_buttons(false);

    let content_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .margin_top(12)
        .margin_bottom(24)
        .margin_start(24)
        .margin_end(24)
        .build();
    content_box.append(&group);

    let toolbar_view = adw::ToolbarView::new();
    toolbar_view.add_top_bar(&header);
    toolbar_view.set_content(Some(&content_box));
    dialog.set_child(Some(&toolbar_view));

    // Validate: local port and remote port must be valid non-zero numbers.
    let validate: Rc<dyn Fn()> = {
        let local_port_row = local_port_row.clone();
        let remote_port_row = remote_port_row.clone();
        let remote_host_row = remote_host_row.clone();
        let add_btn = add_btn.clone();
        Rc::new(move || {
            let lp_ok = local_port_row.text().parse::<u16>().is_ok();
            let rp_ok = remote_port_row.text().parse::<u16>().is_ok();
            let rh_ok = !remote_host_row.text().is_empty();
            add_btn.set_sensitive(lp_ok && rp_ok && rh_ok);
        })
    };
    {
        let v = Rc::clone(&validate);
        local_port_row.connect_changed(move |_| v());
    }
    {
        let v = Rc::clone(&validate);
        remote_port_row.connect_changed(move |_| v());
    }
    {
        let v = Rc::clone(&validate);
        remote_host_row.connect_changed(move |_| v());
    }

    // Cancel.
    {
        let dialog = dialog.clone();
        cancel_btn.connect_clicked(move |_| {
            dialog.close();
        });
    }

    // Submit.
    {
        let dialog = dialog.clone();
        let host_id = host.id.to_string();
        let existing_forwards = std::cell::RefCell::new(host.port_forwards.clone());
        let rt = rt.clone();
        let tx = tx.clone();
        add_btn.connect_clicked(move |_| {
            let local_port: u16 = local_port_row.text().parse().unwrap_or(0);
            let remote_host = remote_host_row.text().to_string();
            let remote_port: u16 = remote_port_row.text().parse().unwrap_or(0);
            let desc = {
                let t = desc_row.text().to_string();
                if t.is_empty() {
                    None
                } else {
                    Some(t)
                }
            };

            existing_forwards.borrow_mut().push(PortForward {
                local_port,
                remote_host,
                remote_port,
                description: desc,
            });

            let host_id = host_id.clone();
            let pf_json = serde_json::to_value(&*existing_forwards.borrow()).unwrap_or_default();
            let update = serde_json::json!({ "port_forwards": pf_json });
            let tx = tx.clone();

            rt.spawn(async move {
                let result =
                    crate::dbus_client::dbus_ssh_update_host(host_id, update.to_string()).await;
                match result {
                    Ok(()) => match crate::dbus_client::dbus_ssh_list_hosts().await {
                        Ok(hosts) => {
                            let _ = tx.send(AppMsg::SshHostsRefreshed(hosts));
                        }
                        Err(e) => {
                            let _ = tx.send(AppMsg::OperationFailed(format!("refresh hosts: {e}")));
                        }
                    },
                    Err(e) => {
                        let _ = tx.send(AppMsg::OperationFailed(format!("add forward: {e}")));
                    }
                }
            });

            dialog.close();
        });
    }

    dialog.present(Some(window));
}

// ---------------------------------------------------------------------------
// SSH host key
// ---------------------------------------------------------------------------

/// Kick off an async fetch of the daemon's recorded host-key fingerprint for
/// `hostname:port` and send the result back via `AppMsg::SshHostKeyFetched`.
pub fn refresh_host_key_row(
    host_id: String,
    hostname: String,
    port: u16,
    rt: &tokio::runtime::Handle,
    tx: &mpsc::Sender<AppMsg>,
) {
    let tx = tx.clone();
    rt.spawn(async move {
        let fingerprint = async {
            let conn = zbus::Connection::system().await?;
            let proxy = DaemonProxy::new(&conn).await?;
            let json = proxy.ssh_list_known_hosts().await?;
            let map: std::collections::HashMap<String, String> = serde_json::from_str(&json)?;
            Ok::<_, anyhow::Error>(map.get(&format!("{hostname}:{port}")).cloned())
        }
        .await;

        match fingerprint {
            Ok(fp) => {
                let _ = tx.send(AppMsg::SshHostKeyFetched {
                    host_id,
                    fingerprint: fp,
                });
            }
            // A daemon that can't answer isn't worth a toast here — the row
            // just stays on its placeholder. Anything the operator actually
            // needs to act on surfaces when they try to connect.
            Err(e) => warn!("could not fetch known hosts: {e}"),
        }
    });
}

/// Show the recorded fingerprint (or its absence) in the Host Key row.
///
/// `None` means the daemon has never connected to this host, so there is
/// nothing to forget and the button stays insensitive.
pub fn apply_host_key(detail: &SshHostDetail, fingerprint: Option<&str>) {
    match fingerprint {
        Some(fp) => {
            // The full SHA-256 hex is 64 characters and would wrap the row.
            // First and last 8 are plenty to eyeball against a mismatch
            // message, and the tooltip carries the whole thing for anyone
            // comparing it properly. Sliced by char, not by byte: the string
            // arrives over D-Bus from a file on disk, and a hand-edited
            // known_hosts.json should not be able to panic the GUI.
            let chars: Vec<char> = fp.chars().collect();
            let short = if chars.len() > 20 {
                let head: String = chars[..8].iter().collect();
                let tail: String = chars[chars.len() - 8..].iter().collect();
                format!("{head}…{tail}")
            } else {
                fp.to_owned()
            };
            detail.host_key_row.set_subtitle(&format!("SHA256 {short}"));
            detail.host_key_row.set_tooltip_text(Some(fp));
            detail.forget_host_key_btn.set_sensitive(true);
        }
        None => {
            detail.host_key_row.set_subtitle("Not yet recorded");
            detail.host_key_row.set_tooltip_text(None);
            detail.forget_host_key_btn.set_sensitive(false);
        }
    }
}

// ---------------------------------------------------------------------------
// FortiGate dashboard
// ---------------------------------------------------------------------------

/// Kick off an async fetch of the FortiGate system status and send the result
/// back to the GTK main thread via `AppMsg::FortigateStatus`.
pub fn refresh_fortigate_dashboard(
    host_id: String,
    hostname: String,
    api_port: u16,
    rt: &tokio::runtime::Handle,
    tx: &mpsc::Sender<AppMsg>,
) {
    let tx = tx.clone();
    rt.spawn(async move {
        // Quick TCP check before making the full API call — avoids a 30s
        // timeout when the host is unreachable (e.g. VPN not connected).
        let addr = format!("{hostname}:{api_port}");
        match tokio::time::timeout(
            std::time::Duration::from_secs(3),
            tokio::net::TcpStream::connect(&addr),
        )
        .await
        {
            Ok(Ok(_)) => {} // reachable, proceed
            _ => {
                // Not reachable — show "Unreachable" without error toast.
                let _ = tx.send(AppMsg::FortigateStatus {
                    host_id,
                    data: serde_json::json!({ "error": "host unreachable" }),
                });
                return;
            }
        }

        let result = async {
            let conn = zbus::Connection::system().await?;
            let proxy = DaemonProxy::new(&conn).await?;
            // Fetch system status (hostname, firmware, serial).
            let resp = proxy
                .fortigate_api(&host_id, "GET", "/api/v2/monitor/system/status", "")
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let mut data: Value =
                serde_json::from_str(&resp).map_err(|e| anyhow::anyhow!("parse error: {e}"))?;
            info!(
                "FortiGate status top-level: {:?}",
                data.as_object().map(|o| o.keys().collect::<Vec<_>>())
            );
            if let Some(r) = data.get("results") {
                info!("FortiGate status results: {r}");
            }

            // Try multiple endpoints for CPU/memory (varies by firmware version).
            let mut found_resource = false;
            for ep in &[
                "/api/v2/monitor/system/resource/usage",
                "/api/v2/monitor/system/performance/status",
            ] {
                if let Ok(res_resp) = proxy.fortigate_api(&host_id, "GET", ep, "").await {
                    if let Ok(res_data) = serde_json::from_str::<Value>(&res_resp) {
                        let res = res_data.get("results").unwrap_or(&res_data);
                        if res.get("cpu").is_some() || res.get("mem").is_some() {
                            data["resource"] = res.clone();
                            found_resource = true;
                            break;
                        }
                    }
                }
            }

            // Fallback: some FortiGate versions include cpu/ram directly in the
            // main status response under "results".
            if !found_resource {
                if let Some(results) = data.get("results") {
                    let has_cpu = results.get("cpu").is_some();
                    let has_mem = results.get("mem").is_some() || results.get("ram").is_some();
                    if has_cpu || has_mem {
                        data["resource"] = results.clone();
                    }
                }
            }

            // Fetch firmware upgrade availability (informational only).
            if let Ok(fw_resp) = proxy
                .fortigate_api(&host_id, "GET", "/api/v2/monitor/system/firmware", "")
                .await
            {
                if let Ok(fw_data) = serde_json::from_str::<Value>(&fw_resp) {
                    let results = fw_data.get("results").unwrap_or(&fw_data);
                    // The firmware endpoint returns "available" array when updates exist.
                    let has_update = results
                        .get("available")
                        .and_then(|a| a.as_array())
                        .map(|a| !a.is_empty())
                        .unwrap_or(false);
                    if has_update {
                        data["firmware_update_available"] = Value::Bool(true);
                        // Include the latest available version for display.
                        if let Some(latest) = results
                            .get("available")
                            .and_then(|a| a.as_array())
                            .and_then(|a| a.first())
                        {
                            data["firmware_update_version"] = latest.clone();
                        }
                    }
                }
            }

            Ok::<Value, anyhow::Error>(data)
        }
        .await;

        match result {
            Ok(data) => {
                let _ = tx.send(AppMsg::FortigateStatus { host_id, data });
            }
            Err(e) => {
                warn!("FortiGate dashboard fetch failed for {host_id}: {e}");
                // Show "Unreachable" in dashboard instead of noisy error toast.
                let _ = tx.send(AppMsg::FortigateStatus {
                    host_id,
                    data: serde_json::json!({ "error": e.to_string() }),
                });
            }
        }
    });
}

/// Apply FortiGate status data to the dashboard rows.
pub fn apply_fortigate_status(detail: &SshHostDetail, data: &Value) {
    // Handle error case — show "Unreachable" in all fields.
    if data.get("error").is_some() {
        let msg = "Unreachable";
        detail.fg_firmware_row.set_subtitle(msg);
        detail.fg_update_badge.set_visible(false);
        detail.fg_hostname_row.set_subtitle(msg);
        detail.fg_serial_row.set_subtitle(msg);
        detail.fg_ha_row.set_subtitle(msg);
        detail.fg_cpu_row.set_subtitle(msg);
        detail.fg_memory_row.set_subtitle(msg);
        return;
    }

    // FortiGate /api/v2/monitor/system/status puts some fields at top level
    // (version, serial, build) and others inside "results" (hostname, etc.).
    let results = data.get("results").unwrap_or(data);

    // Helper: check both top-level and results for a field.
    let get_str = |key: &str| -> &str {
        data.get(key)
            .and_then(|v| v.as_str())
            .or_else(|| results.get(key).and_then(|v| v.as_str()))
            .unwrap_or("--")
    };

    let version = get_str("version");
    let build = data.get("build").and_then(|v| v.as_u64()).unwrap_or(0);
    let firmware = if build > 0 {
        format!("{version} (build {build})")
    } else {
        version.to_string()
    };
    detail.fg_firmware_row.set_subtitle(&firmware);

    // Show "Update available" badge if firmware update info is present.
    let has_fw_update = data
        .get("firmware_update_available")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    detail.fg_update_badge.set_visible(has_fw_update);
    if has_fw_update {
        if let Some(ver) = data.get("firmware_update_version") {
            let ver_str = ver
                .get("version")
                .and_then(|v| v.as_str())
                .unwrap_or("new version");
            detail
                .fg_update_badge
                .set_tooltip_text(Some(&format!("Available: {ver_str}")));
        }
    }

    detail.fg_hostname_row.set_subtitle(get_str("hostname"));
    detail.fg_serial_row.set_subtitle(get_str("serial"));
    detail.fg_ha_row.set_subtitle(get_str("ha_mode"));

    // CPU/Memory — check multiple locations (varies by firmware version).
    let resource = data.get("resource");
    let cpu = resource
        .and_then(|r| r.get("cpu"))
        .and_then(|v| v.as_u64())
        .or_else(|| results.get("cpu").and_then(|v| v.as_u64()))
        .or_else(|| data.get("cpu").and_then(|v| v.as_u64()))
        .map(|v| format!("{v}%"))
        .unwrap_or_else(|| "--".to_owned());
    detail.fg_cpu_row.set_subtitle(&cpu);

    // Memory — also check "ram" key used by some firmware versions.
    let mem = resource
        .and_then(|r| r.get("mem").or_else(|| r.get("ram")))
        .and_then(|v| v.as_u64())
        .or_else(|| results.get("mem").and_then(|v| v.as_u64()))
        .or_else(|| results.get("ram").and_then(|v| v.as_u64()))
        .or_else(|| data.get("mem").and_then(|v| v.as_u64()))
        .map(|v| format!("{v}%"))
        .unwrap_or_else(|| "--".to_owned());
    detail.fg_memory_row.set_subtitle(&mem);
}

// ---------------------------------------------------------------------------
// Terminal launch
// ---------------------------------------------------------------------------

fn ssh_terminal_shell_wrapper(ssh_cmd: &str) -> String {
    format!(
        "{ssh_cmd}; rc=$?; echo ''; echo \"SSH session ended (exit status: $rc)\"; echo 'Press Enter to close...'; read _"
    )
}

const SSH_TERMINALS: &[(&str, &[&str])] = &[
    ("konsole", &["--noclose", "-e", "/bin/sh", "-c"]),
    ("gnome-terminal", &["--", "sh", "-c"]),
    ("kgx", &["--", "sh", "-c"]),
    ("xfce4-terminal", &["--hold", "-x", "sh", "-c"]),
    ("alacritty", &["--hold", "-e", "sh", "-c"]),
    ("kitty", &["sh", "-c"]),
    ("foot", &["sh", "-c"]),
    ("wezterm", &["start", "--", "sh", "-c"]),
    ("xterm", &["-hold", "-e", "sh", "-c"]),
];

/// Detect available terminal emulator and spawn an SSH session.
///
/// `ssh_cmd` is the complete `ssh …` invocation (including `-i` for key auth),
/// built by the daemon's `ssh_connect_command` D-Bus method.
///
/// The SSH command is wrapped so the terminal stays open if the connection
/// fails or the user wants to reconnect — the shell prompt remains active.
pub fn launch_ssh_terminal(ssh_cmd: &str) {
    // Wrap in a shell that keeps the terminal open after SSH exits.
    // Capture `$?` immediately before `echo ''` overwrites the exit status.
    let shell_wrapper = ssh_terminal_shell_wrapper(ssh_cmd);

    for (term, prefix_args) in SSH_TERMINALS {
        if which_exists(term) {
            let mut cmd = std::process::Command::new(term);
            for arg in *prefix_args {
                cmd.arg(arg);
            }
            cmd.arg(&shell_wrapper);
            match cmd.spawn() {
                Ok(_) => {
                    info!("launched SSH session in {term}: {ssh_cmd}");
                    return;
                }
                Err(e) => {
                    error!("failed to launch {term}: {e}");
                    continue;
                }
            }
        }
    }

    error!("no suitable terminal emulator found for SSH session");
}

fn build_freerdp_args(
    client: &str,
    hostname: &str,
    port: u16,
    username: &str,
    has_password: bool,
) -> Vec<String> {
    let cert_flag = if client == "xfreerdp3" {
        "/cert:tofu"
    } else {
        "/cert-tofu"
    };
    let mut args = vec![
        format!("/v:{hostname}:{port}"),
        format!("/u:{username}"),
        "/dynamic-resolution".into(),
        "+clipboard".into(),
        cert_flag.into(),
    ];
    if has_password {
        args.push("/from-stdin".into());
    }
    args
}

fn rdp_private_dir() -> Result<std::path::PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};

    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
        .map(|p| p.join("supermgr-rdp"))
        .or_else(|| {
            std::env::var_os("XDG_CACHE_HOME")
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join("supermgr").join("rdp"))
        })
        .or_else(|| {
            std::env::var_os("HOME")
                .map(std::path::PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".cache").join("supermgr").join("rdp"))
        })
        .ok_or_else(|| "cannot resolve private user runtime/cache directory for RDP".to_string())?;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&base)
        .map_err(|e| format!("create private RDP directory {}: {e}", base.display()))?;
    let meta = std::fs::symlink_metadata(&base)
        .map_err(|e| format!("stat private RDP directory {}: {e}", base.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "refusing symlinked RDP directory {}",
            base.display()
        ));
    }
    std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("chmod 0700 {}: {e}", base.display()))?;
    Ok(base)
}

fn write_remmina_profile(
    profile_dir: &std::path::Path,
    hostname: &str,
    port: u16,
    username: &str,
) -> Result<std::path::PathBuf, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;

    let profile_path = profile_dir.join(format!("rdp-{}.remmina", uuid::Uuid::new_v4().simple()));
    // Never write plaintext `password=` to disk; Remmina prompts interactively if needed.
    let profile = format!(
        "[remmina]\n\
         name={username}@{hostname}\n\
         protocol=RDP\n\
         server={hostname}:{port}\n\
         username={username}\n\
         resolution_mode=2\n\
         colordepth=99\n\
         quality=2\n\
         shareclipboard=true\n\
         disablepasswordstoring=1\n"
    );
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&profile_path)
        .map_err(|e| format!("write remmina profile {}: {e}", profile_path.display()))?;
    file.write_all(profile.as_bytes())
        .map_err(|e| format!("write remmina profile {}: {e}", profile_path.display()))?;
    Ok(profile_path)
}

/// Launch an RDP session to the given host.
///
/// Tries common RDP clients: xfreerdp3, xfreerdp, remmina.
pub fn launch_rdp(
    hostname: &str,
    port: u16,
    username: &str,
    password: Option<&str>,
) -> Result<String, String> {
    supermgr_core::sanitize::validate_host_or_ip(hostname)
        .map_err(|e| format!("Invalid RDP host: {e}"))?;
    if username.chars().any(char::is_control) {
        return Err("Invalid RDP username".into());
    }

    let preferred = crate::settings::AppSettings::load().rdp_client;
    let all_clients = ["xfreerdp3", "xfreerdp", "remmina"];

    // If user selected a specific client, try only that one.
    // "auto" tries all in order.
    let candidates: Vec<&str> = if preferred == "auto" {
        all_clients.to_vec()
    } else {
        all_clients
            .into_iter()
            .filter(|name| *name == preferred)
            .collect()
    };

    let pw_non_empty = password.filter(|pw| !pw.is_empty());

    for client in candidates {
        if !which_exists(client) {
            continue;
        }
        if client == "remmina" {
            let dir = match rdp_private_dir() {
                Ok(d) => d,
                Err(e) => {
                    error!("failed to prepare private remmina directory: {e}");
                    continue;
                }
            };
            let profile_path = match write_remmina_profile(&dir, hostname, port, username) {
                Ok(p) => p,
                Err(e) => {
                    error!("failed to write remmina profile: {e}");
                    continue;
                }
            };
            match std::process::Command::new("remmina")
                .arg("-c")
                .arg(&profile_path)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            {
                Ok(_) => {
                    std::thread::spawn(move || {
                        std::thread::sleep(std::time::Duration::from_secs(5));
                        let _ = std::fs::remove_file(profile_path);
                    });
                    info!("launched RDP via remmina to {hostname}:{port}");
                    return Ok(format!("Launching RDP to {hostname}:{port} via remmina"));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&profile_path);
                    error!("failed to launch remmina: {e}");
                    continue;
                }
            }
        } else {
            let args = build_freerdp_args(client, hostname, port, username, pw_non_empty.is_some());
            let mut cmd = std::process::Command::new(client);
            cmd.args(&args)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if pw_non_empty.is_some() {
                cmd.stdin(std::process::Stdio::piped());
            } else {
                cmd.stdin(std::process::Stdio::null());
            }
            match cmd.spawn() {
                Ok(mut child) => {
                    if let (Some(pw), Some(mut stdin)) = (pw_non_empty, child.stdin.take()) {
                        let mut secret = Vec::with_capacity(pw.len() + 1);
                        secret.extend_from_slice(pw.as_bytes());
                        secret.push(b'\n');
                        std::thread::spawn(move || {
                            use std::io::Write as _;
                            let _ = stdin.write_all(&secret);
                            let _ = stdin.flush();
                            secret.fill(0);
                            std::hint::black_box(&mut secret);
                        });
                    }
                    info!("launched RDP via {client} to {hostname}:{port}");
                    return Ok(format!("Launching RDP to {hostname}:{port} via {client}"));
                }
                Err(e) => {
                    error!("failed to launch {client}: {e}");
                    continue;
                }
            }
        }
    }

    if preferred != "auto" {
        Err(format!(
            "RDP client '{preferred}' not found — install it or switch to Auto in Settings"
        ))
    } else {
        Err("No RDP client found — install freerdp or remmina".into())
    }
}

/// Launch a VNC session to the given host.
///
/// Tries common VNC clients: vncviewer (TigerVNC/RealVNC), remmina.
pub fn launch_vnc(hostname: &str, port: u16) -> Result<String, String> {
    let clients: &[(&str, Vec<String>)] = &[
        ("vncviewer", vec![format!("{hostname}:{port}")]),
        (
            "remmina",
            vec!["-c".into(), format!("vnc://{hostname}:{port}")],
        ),
    ];

    for (client, args) in clients {
        if which_exists(client) {
            let mut cmd = std::process::Command::new(client);
            for arg in args {
                cmd.arg(arg);
            }
            match cmd.spawn() {
                Ok(_) => {
                    info!("launched VNC session via {client} to {hostname}:{port}");
                    return Ok(format!("Launching VNC to {hostname}:{port} via {client}"));
                }
                Err(e) => {
                    error!("failed to launch {client}: {e}");
                    continue;
                }
            }
        }
    }
    Err("No VNC client found — install tigervnc or remmina".into())
}

/// Check whether an executable is on PATH.
fn which_exists(name: &str) -> bool {
    std::env::var_os("PATH")
        .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join(name).is_file()))
        .unwrap_or(false)
}

// ---------------------------------------------------------------------------
// FortiGate CIS compliance check
// ---------------------------------------------------------------------------

/// Kick off an async CIS compliance check and send the result back to the
/// GTK main thread via `AppMsg::FortigateCompliance`.
pub fn run_fortigate_compliance(
    host_id: String,
    rt: &tokio::runtime::Handle,
    tx: &mpsc::Sender<AppMsg>,
) {
    let tx = tx.clone();
    rt.spawn(async move {
        let result = async {
            let conn = zbus::Connection::system().await?;
            let proxy = DaemonProxy::new(&conn).await?;
            let resp = proxy
                .fortigate_compliance_check(&host_id)
                .await
                .map_err(|e| anyhow::anyhow!("{e}"))?;
            let data: Value =
                serde_json::from_str(&resp).map_err(|e| anyhow::anyhow!("parse error: {e}"))?;
            Ok::<Value, anyhow::Error>(data)
        }
        .await;

        match result {
            Ok(data) => {
                let _ = tx.send(AppMsg::FortigateCompliance { host_id, data });
            }
            Err(e) => {
                warn!("FortiGate compliance check failed for {host_id}: {e}");
                let _ = tx.send(AppMsg::FortigateCompliance {
                    host_id,
                    data: serde_json::json!({ "error": e.to_string() }),
                });
            }
        }
    });
}

/// Show a dialog with CIS compliance check results.
pub fn show_compliance_dialog(parent: &adw::ApplicationWindow, data: &Value) {
    let dialog = adw::AlertDialog::builder()
        .heading("CIS Compliance Check")
        .build();

    if let Some(err) = data.get("error").and_then(|v| v.as_str()) {
        dialog.set_body(&format!("Compliance check failed: {err}"));
        dialog.add_response("close", "Close");
        dialog.present(Some(parent));
        return;
    }

    let score = data.get("score").and_then(|v| v.as_str()).unwrap_or("--");
    let passed = data.get("passed").and_then(|v| v.as_u64()).unwrap_or(0);
    let failed = data.get("failed").and_then(|v| v.as_u64()).unwrap_or(0);
    let total = data.get("total").and_then(|v| v.as_u64()).unwrap_or(0);

    let mut body = format!("Score: {score}  ({passed} passed, {failed} failed, {total} total)\n\n");

    if let Some(checks) = data.get("checks").and_then(|v| v.as_array()) {
        for check in checks {
            let name = check.get("name").and_then(|v| v.as_str()).unwrap_or("?");
            let status = check.get("status").and_then(|v| v.as_str()).unwrap_or("?");
            let detail = check.get("detail").and_then(|v| v.as_str()).unwrap_or("");
            let icon = if status == "pass" { "[PASS]" } else { "[FAIL]" };
            if detail.is_empty() {
                body.push_str(&format!("{icon} {name}\n"));
            } else {
                body.push_str(&format!("{icon} {name} - {detail}\n"));
            }
        }
    }

    dialog.set_body(&body);
    dialog.add_response("close", "Close");
    dialog.present(Some(parent));
}

#[cfg(test)]
mod configuration_tests {
    use super::*;
    fn host(id: u128) -> HostSummary {
        serde_json::from_value(serde_json::json!({
            "id":uuid::Uuid::from_u128(id),"label":format!("host-{id}"),"hostname":"test.invalid","port":22,
            "username":"operator","device_type":"linux","auth_method":"key","group":"", "customer":"", "has_api":false,"pinned":false
        })).unwrap()
    }
    #[test]
    fn missing_jump_credentials_offer_to_edit_the_jump_host() {
        let mut target = host(1);
        let mut jump = host(2);
        target.proxy_jump = Some(jump.id);
        jump.auth_key_id = Some(uuid::Uuid::from_u128(10));
        let (id, message) =
            connection_issue(&target, &[target.clone(), jump.clone()], &[]).unwrap();
        assert_eq!(id, jump.id);
        assert!(message.contains("key that no longer exists"));
        jump.auth_method = AuthMethod::Password;
        assert!(connection_issue(&target, &[jump], &[]).is_none());
    }
    #[test]
    fn missing_or_cyclic_jump_hosts_are_actionable_but_agent_auth_is_valid() {
        let mut target = host(1);
        let mut jump = host(2);
        assert!(connection_issue(&target, &[], &[]).is_none());
        target.proxy_jump = Some(jump.id);
        assert_eq!(connection_issue(&target, &[], &[]).unwrap().0, target.id);
        jump.proxy_jump = Some(target.id);
        let (_, message) = connection_issue(&target, &[target.clone(), jump], &[]).unwrap();
        assert!(message.contains("loop"));
    }

    #[test]
    fn ssh_wrapper_captures_exit_status_before_echo_and_xfce_uses_x_flag() {
        let wrapped = ssh_terminal_shell_wrapper("ssh host");
        assert!(wrapped.starts_with("ssh host; rc=$?; echo '';"));
        assert!(wrapped.contains("exit status: $rc"));

        let xfce = SSH_TERMINALS
            .iter()
            .find(|(name, _)| *name == "xfce4-terminal")
            .unwrap();
        assert_eq!(xfce.1, &["--hold", "-x", "sh", "-c"]);
    }

    #[test]
    fn freerdp_args_use_tofu_and_stdin_never_argv_password() {
        let args3 = build_freerdp_args("xfreerdp3", "10.0.0.5", 3389, "admin", true);
        assert!(args3.contains(&"/cert:tofu".to_string()));
        assert!(args3.contains(&"/from-stdin".to_string()));
        assert!(!args3.iter().any(|a| a.starts_with("/p:")));

        let args2 = build_freerdp_args("xfreerdp", "10.0.0.5", 3389, "admin", true);
        assert!(args2.contains(&"/cert-tofu".to_string()));
        assert!(!args2.contains(&"/cert-ignore".to_string()));
        assert!(args2.contains(&"/from-stdin".to_string()));
        assert!(!args2.iter().any(|a| a.starts_with("/p:")));
    }

    #[test]
    fn remmina_profile_is_0600_and_omits_plaintext_password() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = write_remmina_profile(dir.path(), "10.0.0.5", 3389, "admin").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let content = std::fs::read_to_string(&path).unwrap();
        assert!(!content.contains("password="));
    }
}
