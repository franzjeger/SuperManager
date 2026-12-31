//! Application settings.
//!
//! # Why this is not in `vpn::dialogs`
//!
//! It used to be, which meant the window that configures the theme, the
//! master password, the Claude API key, the UniFi cloud credentials and the
//! RDP client lived in a file whose own doc comment describes it as "VPN
//! import/edit dialogs". Nothing about these settings is a VPN concern; they
//! were there because that is where the first one happened to be written.
//!
//! # Pages, not one long scroll
//!
//! The dialog was a single `AdwPreferencesPage` holding seven groups —
//! Appearance, Claude Console, Remote Desktop, UniFi Cloud, Security,
//! Notifications and Backup — inside a 420x600 box. Seven unrelated topics in
//! one 600px scroller is the settings equivalent of the single-column detail
//! pane the rest of the redesign removed: everything is present, nothing is
//! findable, and the only way to know whether a setting exists is to scroll
//! to the bottom and check.
//!
//! `AdwPreferencesDialog` gives each topic a page and a tab, which is the
//! platform's own answer to exactly this. The groups themselves are unchanged
//! — same rows, same handlers, same `AppSettings` writes. Only what carries
//! them is different.

use std::sync::{mpsc, Arc, Mutex};

use gtk4::{gio, prelude::*};
use libadwaita as adw;
use libadwaita::prelude::*;
use tracing::error;

use crate::app::AppMsg;
use crate::settings::{AppSettings, ColorScheme};

/// Show the application settings dialog.
pub fn show_settings_dialog(
    window: &adw::ApplicationWindow,
    app_settings: Arc<Mutex<AppSettings>>,
    tx: &mpsc::Sender<AppMsg>,
    rt: &tokio::runtime::Handle,
) {
    let dialog = adw::PreferencesDialog::builder()
        .title("Settings")
        .content_width(500)
        .content_height(480)
        .build();

    let appearance_group = adw::PreferencesGroup::builder().title("Appearance").build();

    let theme_model = gtk4::StringList::new(&["Follow System", "Light", "Dark"]);
    let theme_row = adw::ComboRow::builder()
        .title("Theme")
        .model(&theme_model)
        .build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        let idx = match s.color_scheme {
            ColorScheme::Default => 0,
            ColorScheme::Light => 1,
            ColorScheme::Dark => 2,
        };
        theme_row.set_selected(idx);
    }
    appearance_group.add(&theme_row);

    let opacity_action_row = adw::ActionRow::builder()
        .title("Opacity")
        .subtitle("Window transparency")
        .build();
    let opacity_adj = gtk4::Adjustment::new(
        app_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .opacity
            * 100.0,
        10.0,
        100.0,
        1.0,
        10.0,
        0.0,
    );
    let opacity_scale = gtk4::Scale::builder()
        .orientation(gtk4::Orientation::Horizontal)
        .adjustment(&opacity_adj)
        .digits(0)
        .draw_value(true)
        .value_pos(gtk4::PositionType::Right)
        .width_request(180)
        .valign(gtk4::Align::Center)
        .build();
    opacity_scale.add_mark(10.0, gtk4::PositionType::Bottom, None);
    opacity_scale.add_mark(50.0, gtk4::PositionType::Bottom, None);
    opacity_scale.add_mark(100.0, gtk4::PositionType::Bottom, None);
    opacity_action_row.add_suffix(&opacity_scale);
    appearance_group.add(&opacity_action_row);

    // --- Claude Console group ---
    let console_group = adw::PreferencesGroup::builder()
        .title("Claude")
        .description("Choose between Claude subscription (free with Claude Code login) or API key (pay-per-token)")
        .build();

    let sub_row = adw::SwitchRow::builder()
        .title("Use Claude subscription")
        .subtitle("Uses `claude` CLI — requires Claude Code login")
        .build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        sub_row.set_active(s.use_claude_subscription);
    }
    console_group.add(&sub_row);

    let api_key_row = adw::PasswordEntryRow::builder()
        .title("Anthropic API Key (only if subscription disabled)")
        .build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        if !s.anthropic_api_key.is_empty() {
            api_key_row.set_text(&s.anthropic_api_key);
        }
        api_key_row.set_sensitive(!s.use_claude_subscription);
    }
    console_group.add(&api_key_row);

    {
        let app_settings = Arc::clone(&app_settings);
        let api_key_row = api_key_row.clone();
        sub_row.connect_active_notify(move |row| {
            let active = row.is_active();
            api_key_row.set_sensitive(!active);
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.use_claude_subscription = active;
            s.save();
        });
    }

    {
        let app_settings = Arc::clone(&app_settings);
        api_key_row.connect_changed(move |row| {
            let key = row.text().to_string();
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.anthropic_api_key = key;
            s.save();
        });
    }

    // --- Security group (GUI session lock / auto-lock) ---
    let security_group = adw::PreferencesGroup::builder()
        .title("Security")
        .description("Locks the SuperManager window on startup and inactivity. Stored credentials are encrypted separately by the daemon.")
        .build();

    let has_pw = crate::master_password::is_set();

    let pw_status_row = adw::ActionRow::builder()
        .title("Session Lock Password")
        .subtitle(if has_pw { "Enabled" } else { "Not set" })
        .build();

    let change_pw_btn = gtk4::Button::builder()
        .label(if has_pw { "Change" } else { "Set" })
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    pw_status_row.add_suffix(&change_pw_btn);

    if has_pw {
        let remove_pw_btn = gtk4::Button::builder()
            .label("Remove")
            .valign(gtk4::Align::Center)
            .css_classes(["flat", "destructive-action"])
            .build();
        pw_status_row.add_suffix(&remove_pw_btn);

        let _app_settings_rm = Arc::clone(&app_settings);
        let pw_status_row_rm = pw_status_row.clone();
        remove_pw_btn.connect_clicked(move |btn| {
            crate::master_password::clear();
            pw_status_row_rm.set_subtitle("Not set");
            btn.set_visible(false);
        });
    }

    security_group.add(&pw_status_row);

    // Change / set password button -> opens a small inline dialog.
    {
        let app_settings = Arc::clone(&app_settings);
        let window = window.clone();
        change_pw_btn.connect_clicked(move |_| {
            show_change_password_dialog(&window, Arc::clone(&app_settings));
        });
    }

    let auto_lock_row = adw::SpinRow::builder()
        .title("Auto-lock timeout")
        .subtitle("Minutes of inactivity (0 = disabled)")
        .adjustment(&gtk4::Adjustment::new(
            app_settings
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .auto_lock_minutes as f64,
            0.0,
            120.0,
            1.0,
            5.0,
            0.0,
        ))
        .build();
    security_group.add(&auto_lock_row);

    {
        let app_settings = Arc::clone(&app_settings);
        auto_lock_row.connect_value_notify(move |row| {
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            #[allow(clippy::cast_sign_loss, clippy::cast_possible_truncation)]
            {
                s.auto_lock_minutes = row.value() as u64;
            }
            s.save();
        });
    }

    let prune_secrets_row = adw::ActionRow::builder()
        .title("Clean Up Orphaned Credentials")
        .subtitle("Remove stored credentials left behind by deleted profiles, keys, or hosts")
        .build();
    let prune_secrets_btn = gtk4::Button::builder()
        .label("Clean Up")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    prune_secrets_row.add_suffix(&prune_secrets_btn);
    prune_secrets_row.set_activatable_widget(Some(&prune_secrets_btn));
    security_group.add(&prune_secrets_row);
    {
        let rt = rt.clone();
        let tx = tx.clone();
        prune_secrets_btn.connect_clicked(move |button| {
            button.set_sensitive(false);
            let (done_tx, done_rx) = tokio::sync::oneshot::channel();
            rt.spawn(async move {
                let res = crate::dbus_client::dbus_prune_orphaned_secrets().await;
                let _ = done_tx.send(res);
            });
            let button = button.clone();
            let tx = tx.clone();
            gtk4::glib::spawn_future_local(async move {
                if let Ok(res) = done_rx.await {
                    match res {
                        Ok(json) => {
                            let pruned = serde_json::from_str::<serde_json::Value>(&json)
                                .ok()
                                .and_then(|v| v.get("pruned").and_then(serde_json::Value::as_u64))
                                .unwrap_or(0);
                            let msg = match pruned {
                                0 => "No orphaned credentials found".to_owned(),
                                1 => "Removed 1 orphaned credential".to_owned(),
                                n => format!("Removed {n} orphaned credentials"),
                            };
                            let _ = tx.send(AppMsg::ShowToast(msg));
                        }
                        Err(e) => {
                            let _ = tx.send(AppMsg::OperationFailed(format!(
                                "Credential cleanup failed: {e}"
                            )));
                        }
                    }
                }
                button.set_sensitive(true);
            });
        });
    }

    // --- Notifications group (webhook) ---
    let notify_group = adw::PreferencesGroup::builder()
        .title("Notifications")
        .description("Send alerts to Slack, Teams, or Discord via webhook")
        .build();

    let webhook_url_row = adw::EntryRow::builder().title("Webhook URL").build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        if !s.webhook_url.is_empty() {
            webhook_url_row.set_text(&s.webhook_url);
        }
    }
    notify_group.add(&webhook_url_row);

    let host_down_toggle = adw::SwitchRow::builder()
        .title("Host down alerts")
        .subtitle("Notify when an SSH host becomes unreachable")
        .build();
    host_down_toggle.set_active(
        app_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .webhook_on_host_down,
    );
    notify_group.add(&host_down_toggle);

    let vpn_disconnect_toggle = adw::SwitchRow::builder()
        .title("VPN disconnect alerts")
        .subtitle("Notify when a VPN tunnel drops unexpectedly")
        .build();
    vpn_disconnect_toggle.set_active(
        app_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .webhook_on_vpn_disconnect,
    );
    notify_group.add(&vpn_disconnect_toggle);

    let test_webhook_row = adw::ActionRow::builder()
        .title("Test Webhook")
        .subtitle("Send a test message to verify the URL works")
        .build();
    let test_webhook_btn = gtk4::Button::builder()
        .label("Test")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    test_webhook_row.add_suffix(&test_webhook_btn);
    notify_group.add(&test_webhook_row);

    // Helper: push the current webhook settings to the daemon over D-Bus so
    // the daemon's in-memory state stays in sync with the GUI settings file.
    fn push_webhook_to_daemon(
        rt: &tokio::runtime::Handle,
        url: String,
        on_host_down: bool,
        on_vpn_disconnect: bool,
    ) {
        rt.spawn(async move {
            use supermgr_core::dbus::DaemonProxy;
            if let Ok(conn) = zbus::Connection::system().await {
                if let Ok(proxy) = DaemonProxy::new(&conn).await {
                    let _ = proxy
                        .set_webhook(url, on_host_down, on_vpn_disconnect)
                        .await;
                }
            }
        });
    }

    // Save webhook URL on change.
    {
        let app_settings = Arc::clone(&app_settings);
        let rt = rt.clone();
        let host_down_toggle = host_down_toggle.clone();
        let vpn_disconnect_toggle = vpn_disconnect_toggle.clone();
        webhook_url_row.connect_changed(move |row| {
            let url = row.text().to_string();
            let on_host_down = host_down_toggle.is_active();
            let on_vpn_disconnect = vpn_disconnect_toggle.is_active();
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.webhook_url = url.clone();
            s.save();
            push_webhook_to_daemon(&rt, url, on_host_down, on_vpn_disconnect);
        });
    }

    // Save host-down toggle on change.
    {
        let app_settings = Arc::clone(&app_settings);
        let rt = rt.clone();
        let webhook_url_row = webhook_url_row.clone();
        let vpn_disconnect_toggle = vpn_disconnect_toggle.clone();
        host_down_toggle.connect_active_notify(move |row| {
            let active = row.is_active();
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.webhook_on_host_down = active;
            s.save();
            let url = webhook_url_row.text().to_string();
            let on_vpn = vpn_disconnect_toggle.is_active();
            push_webhook_to_daemon(&rt, url, active, on_vpn);
        });
    }

    // Save VPN-disconnect toggle on change.
    {
        let app_settings = Arc::clone(&app_settings);
        let rt = rt.clone();
        let webhook_url_row = webhook_url_row.clone();
        let host_down_toggle = host_down_toggle.clone();
        vpn_disconnect_toggle.connect_active_notify(move |row| {
            let active = row.is_active();
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.webhook_on_vpn_disconnect = active;
            s.save();
            let url = webhook_url_row.text().to_string();
            let on_host = host_down_toggle.is_active();
            push_webhook_to_daemon(&rt, url, on_host, active);
        });
    }

    // Test Webhook button.
    {
        let rt = rt.clone();
        let tx = tx.clone();
        test_webhook_btn.connect_clicked(move |_| {
            let tx = tx.clone();
            rt.spawn(async move {
                use supermgr_core::dbus::DaemonProxy;
                if let Ok(conn) = zbus::Connection::system().await {
                    if let Ok(proxy) = DaemonProxy::new(&conn).await {
                        match proxy.test_webhook().await {
                            Ok(_) => {
                                let _ = tx.send(crate::app::AppMsg::ShowToast(
                                    "Webhook test sent successfully".into(),
                                ));
                            }
                            Err(e) => {
                                let _ = tx.send(crate::app::AppMsg::OperationFailed(format!(
                                    "Webhook test failed: {e}"
                                )));
                            }
                        }
                    }
                }
            });
        });
    }

    let anthropic_model = adw::EntryRow::builder().title("Claude model").build();
    anthropic_model.set_tooltip_text(Some("Used by the console and provisioning, with API key or Claude subscription. Leave blank to use the default model."));
    anthropic_model.set_text(
        &app_settings
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .anthropic_model,
    );
    console_group.add(&anthropic_model);
    {
        let settings = Arc::clone(&app_settings);
        anthropic_model.connect_changed(move |row| {
            let mut s = settings.lock().unwrap_or_else(|e| e.into_inner());
            s.anthropic_model = row.text().trim().to_owned();
            s.save();
        });
    }
    let openai_group = adw::PreferencesGroup::builder()
        .title("OpenAI API")
        .description(
            "Separate API billing. For your ChatGPT subscription, choose Codex in the assistant.",
        )
        .build();
    let openai_key = adw::PasswordEntryRow::builder()
        .title("OpenAI API key")
        .build();
    let openai_model = adw::EntryRow::builder().title("OpenAI model").build();
    {
        let settings = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        openai_key.set_text(&settings.openai_api_key);
        openai_model.set_text(&settings.openai_model);
    }
    openai_group.add(&openai_key);
    openai_group.add(&openai_model);
    {
        let settings = Arc::clone(&app_settings);
        openai_key.connect_changed(move |row| {
            let mut s = settings.lock().unwrap_or_else(|e| e.into_inner());
            s.openai_api_key = row.text().trim().to_owned();
            s.save();
        });
    }
    {
        let settings = Arc::clone(&app_settings);
        openai_model.connect_changed(move |row| {
            let mut s = settings.lock().unwrap_or_else(|e| e.into_inner());
            s.openai_model = row.text().trim().to_owned();
            s.save();
        });
    }
    let codex_group = adw::PreferencesGroup::builder().title("Codex")
        .description("Uses the Codex CLI and its existing ChatGPT login. SuperManager never reads your login tokens.")
        .build();
    let login_row = adw::ActionRow::builder()
        .title("ChatGPT account")
        .subtitle("Sign in using your browser; requires Codex CLI on this computer")
        .build();
    let login_button = gtk4::Button::with_label("Sign in…");
    login_button.set_valign(gtk4::Align::Center);
    login_row.add_suffix(&login_button);
    login_row.set_activatable_widget(Some(&login_button));
    codex_group.add(&login_row);
    {
        let rt = rt.clone();
        let tx = tx.clone();
        login_button.connect_clicked(move |button| {
            button.set_sensitive(false);
            let tx = tx.clone();
            let (done_tx, done_rx) = mpsc::channel();
            rt.spawn(async move {
                let result = tokio::time::timeout(std::time::Duration::from_secs(180),
                    tokio::process::Command::new("codex").arg("login")
                        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null())
                        .stderr(std::process::Stdio::null()).kill_on_drop(true).status()).await;
                let message = match result {
                    Ok(Ok(status)) if status.success() => AppMsg::ShowToast("Codex sign-in complete".into()),
                    Ok(Err(_)) => AppMsg::OperationFailed("Codex CLI is unavailable. Install Codex, then sign in again.".into()),
                    _ => AppMsg::OperationFailed("Codex sign-in did not complete. You can also run 'codex login' in a terminal.".into()),
                };
                let _ = tx.send(message);
                let _ = done_tx.send(());
            });
            let button = button.clone();
            gtk4::glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
                if matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                    gtk4::glib::ControlFlow::Continue
                } else {
                    button.set_sensitive(true);
                    gtk4::glib::ControlFlow::Break
                }
            });
        });
    }

    // --- Backup & Restore group ---
    let backup_group = adw::PreferencesGroup::builder()
        .title("Backup & Restore")
        .description("Encrypted portable backups (Argon2id + AES-256-GCM) for Linux and Mac. Legacy unencrypted backups remain importable.")
        .build();

    let export_row = adw::ActionRow::builder()
        .title("Export Encrypted Backup")
        .subtitle("Save all profiles, SSH keys, hosts, secrets and settings with a passphrase")
        .build();
    let export_btn = gtk4::Button::builder()
        .label("Export")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    export_row.add_suffix(&export_btn);
    backup_group.add(&export_row);

    let import_row = adw::ActionRow::builder()
        .title("Import Backup")
        .subtitle("Restore configuration from an encrypted or legacy backup file")
        .build();
    let import_btn = gtk4::Button::builder()
        .label("Import")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    import_row.add_suffix(&import_btn);
    backup_group.add(&import_row);

    let verify_row = adw::ActionRow::builder()
        .title("Verify Backup")
        .subtitle("Check a portable backup without importing it")
        .build();
    let verify_btn = gtk4::Button::with_label("Verify…");
    verify_btn.set_valign(gtk4::Align::Center);
    verify_row.add_suffix(&verify_btn);
    verify_row.set_activatable_widget(Some(&verify_btn));
    backup_group.add(&verify_row);

    // Helper: prompt for a passphrase (optionally with confirmation for export).
    fn prompt_backup_passphrase(
        window: &adw::ApplicationWindow,
        title: &str,
        action_label: &str,
        confirm_field: bool,
        on_submit: impl Fn(String) + 'static,
    ) {
        let dialog = adw::Dialog::builder()
            .title(title)
            .content_width(360)
            .build();
        let group = adw::PreferencesGroup::new();
        let pass_row = adw::PasswordEntryRow::builder()
            .title("Passphrase")
            .build();
        group.add(&pass_row);
        let confirm_row = adw::PasswordEntryRow::builder()
            .title("Confirm passphrase")
            .visible(confirm_field)
            .build();
        group.add(&confirm_row);

        let hint = gtk4::Label::builder()
            .label(if confirm_field {
                "At least 8 characters. Keep this passphrase safe — it cannot be recovered."
            } else {
                "Enter the passphrase used to encrypt this backup."
            })
            .wrap(true)
            .xalign(0.0)
            .css_classes(["dim-label", "caption"])
            .build();

        let cancel_btn = gtk4::Button::builder().label("Cancel").build();
        let ok_btn = gtk4::Button::builder()
            .label(action_label)
            .css_classes(["suggested-action"])
            .sensitive(false)
            .build();

        let header = adw::HeaderBar::new();
        header.pack_start(&cancel_btn);
        header.pack_end(&ok_btn);
        header.set_show_start_title_buttons(false);
        header.set_show_end_title_buttons(false);

        let body = gtk4::Box::builder()
            .orientation(gtk4::Orientation::Vertical)
            .spacing(10)
            .margin_top(12)
            .margin_bottom(16)
            .margin_start(16)
            .margin_end(16)
            .build();
        body.append(&group);
        body.append(&hint);

        let toolbar = adw::ToolbarView::new();
        toolbar.add_top_bar(&header);
        toolbar.set_content(Some(&body));
        dialog.set_child(Some(&toolbar));

        let validate = {
            let pass_row = pass_row.clone();
            let confirm_row = confirm_row.clone();
            let ok_btn = ok_btn.clone();
            move || {
                let p = pass_row.text();
                let valid = if confirm_field {
                    p.len() >= 8 && p == confirm_row.text()
                } else {
                    !p.is_empty()
                };
                ok_btn.set_sensitive(valid);
            }
        };
        {
            let v = validate.clone();
            pass_row.connect_changed(move |_| v());
        }
        {
            let v = validate;
            confirm_row.connect_changed(move |_| v());
        }
        {
            let dialog = dialog.clone();
            cancel_btn.connect_clicked(move |_| {
                dialog.close();
            });
        }
        {
            let dialog = dialog.clone();
            let pass_row = pass_row.clone();
            ok_btn.connect_clicked(move |_| {
                let pass = pass_row.text().to_string();
                dialog.close();
                on_submit(pass);
            });
        }
        dialog.present(Some(window));
    }

    {
        let window = window.clone();
        verify_btn.connect_clicked(move |_| {
            let window = window.clone();
            let file_dialog = gtk4::FileDialog::builder()
                .title("Verify Backup")
                .modal(true)
                .build();
            let parent = window.clone();
            file_dialog.open(Some(&parent), gio::Cancellable::NONE, move |result| {
                let Ok(file) = result else { return };
                let Some(path) = file.path() else { return };
                let window = window.clone();
                gtk4::glib::spawn_future_local(async move {
                    let bytes = match gio::spawn_blocking(move || std::fs::read(path)).await {
                        Ok(Ok(b)) => b,
                        _ => {
                            let alert = adw::AlertDialog::builder()
                                .heading("Backup check failed")
                                .body("Could not read the selected file.")
                                .build();
                            alert.add_response("close", "Close");
                            alert.present(Some(&window));
                            return;
                        }
                    };
                    if std::str::from_utf8(&bytes)
                        .is_ok_and(supermgr_core::backup::is_encrypted_backup)
                    {
                        let win_after = window.clone();
                        prompt_backup_passphrase(
                            &window,
                            "Verify Encrypted Backup",
                            "Verify",
                            false,
                            move |passphrase| {
                                let bytes = bytes.clone();
                                let win = win_after.clone();
                                gtk4::glib::spawn_future_local(async move {
                                    let result = gio::spawn_blocking(move || {
                                        crate::backup::verify_with_passphrase(&bytes, &passphrase)
                                    })
                                    .await;
                                    let (heading, body) = match result {
                                        Ok(Ok(summary)) => ("Backup checked", summary),
                                        Ok(Err(e)) => ("Backup check failed", e.to_string()),
                                        Err(_) => (
                                            "Backup check failed",
                                            "The file could not be checked.".into(),
                                        ),
                                    };
                                    let alert = adw::AlertDialog::builder()
                                        .heading(heading)
                                        .body(&body)
                                        .build();
                                    alert.add_response("close", "Close");
                                    alert.present(Some(&win));
                                });
                            },
                        );
                        return;
                    }
                    let result = gio::spawn_blocking(move || crate::backup::verify(&bytes)).await;
                    let (heading, body) = match result {
                        Ok(Ok(summary)) => ("Backup checked", summary),
                        Ok(Err(e)) => ("Backup check failed", e.to_string()),
                        Err(_) => (
                            "Backup check failed",
                            "The file could not be checked.".into(),
                        ),
                    };
                    let alert = adw::AlertDialog::builder()
                        .heading(heading)
                        .body(&body)
                        .build();
                    alert.add_response("close", "Close");
                    alert.present(Some(&window));
                });
            });
        });
    }

    // Export button: ask for passphrase, choose file, fetch config, attach GUI
    // settings, encrypt with Argon2id + AES-256-GCM, and write atomically 0600.
    {
        let window = window.clone();
        let tx = tx.clone();
        let rt = rt.clone();
        export_btn.connect_clicked(move |_| {
            let window_p = window.clone();
            let tx = tx.clone();
            let rt = rt.clone();
            prompt_backup_passphrase(
                &window,
                "Encrypt Backup",
                "Continue",
                true,
                move |passphrase| {
                    let filter = gtk4::FileFilter::new();
                    filter.set_name(Some("Encrypted SuperManager backup (*.json)"));
                    filter.add_pattern("*.json");

                    let dialog = gtk4::FileDialog::builder()
                        .title("Export Encrypted SuperManager Backup")
                        .initial_name("supermanager-backup.encrypted.json")
                        .default_filter(&filter)
                        .modal(true)
                        .build();

                    let tx = tx.clone();
                    let rt = rt.clone();
                    dialog.save(Some(&window_p), gio::Cancellable::NONE, move |result| {
                        let path = match result {
                            Ok(file) => match file.path() {
                                Some(p) => p,
                                None => return,
                            },
                            Err(ref e)
                                if e.matches(gio::IOErrorEnum::Cancelled)
                                    || e.matches(gio::IOErrorEnum::Failed) =>
                            {
                                return;
                            }
                            Err(e) => {
                                error!("export file dialog error: {e}");
                                let _ =
                                    tx.send(AppMsg::OperationFailed(format!("File dialog: {e}")));
                                return;
                            }
                        };

                        let tx = tx.clone();
                        let passphrase = passphrase.clone();
                        rt.spawn(async move {
                            match crate::dbus_client::dbus_export_all().await {
                                Ok(json) => {
                                    let with_gui = crate::backup::attach_local_gui_settings(&json);
                                    match supermgr_core::backup::encrypt_portable_backup(
                                        &with_gui,
                                        &passphrase,
                                    ) {
                                        Ok(sealed) => {
                                            match crate::backup::write_private(
                                                &path,
                                                sealed.as_bytes(),
                                            ) {
                                                Ok(()) => {
                                                    let _ = tx.send(AppMsg::ShowToast(format!(
                                                        "Encrypted backup saved to {}",
                                                        path.display()
                                                    )));
                                                }
                                                Err(e) => {
                                                    let _ = tx.send(AppMsg::OperationFailed(
                                                        format!("Failed to write file: {e}"),
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = tx.send(AppMsg::OperationFailed(format!(
                                                "Backup encryption failed: {e}"
                                            )));
                                        }
                                    }
                                }
                                Err(e) => {
                                    error!("export_all failed: {e}");
                                    let _ = tx
                                        .send(AppMsg::OperationFailed(format!("Export failed: {e}")));
                                }
                            }
                        });
                    });
                },
            );
        });
    }

    // Import button: open a backup file, decrypt if encrypted, restore local
    // GUI settings, and import into daemon via ImportAll.
    {
        let window = window.clone();
        let tx = tx.clone();
        let rt = rt.clone();
        import_btn.connect_clicked(move |_| {
            let filter = gtk4::FileFilter::new();
            filter.set_name(Some("JSON backup (*.json)"));
            filter.add_pattern("*.json");

            let dialog = gtk4::FileDialog::builder()
                .title("Import SuperManager Backup")
                .default_filter(&filter)
                .modal(true)
                .build();

            let window_p = window.clone();
            let tx = tx.clone();
            let rt = rt.clone();
            dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
                let file = match result {
                    Ok(f) => f,
                    Err(ref e)
                        if e.matches(gio::IOErrorEnum::Cancelled)
                            || e.matches(gio::IOErrorEnum::Failed) =>
                    {
                        return;
                    }
                    Err(e) => {
                        error!("import file dialog error: {e}");
                        let _ = tx.send(AppMsg::OperationFailed(format!("File dialog: {e}")));
                        return;
                    }
                };

                let Some(path) = file.path() else {
                    let _ = tx.send(AppMsg::OperationFailed(
                        "Cannot import: file has no local path".into(),
                    ));
                    return;
                };

                let window_p = window_p.clone();
                let tx = tx.clone();
                let rt = rt.clone();
                gtk4::glib::spawn_future_local(async move {
                    let data = match gio::spawn_blocking(move || std::fs::read_to_string(&path))
                        .await
                    {
                        Ok(Ok(d)) => d,
                        Ok(Err(e)) => {
                            let _ = tx.send(AppMsg::OperationFailed(format!(
                                "Failed to read file: {e}"
                            )));
                            return;
                        }
                        Err(_) => {
                            let _ = tx.send(AppMsg::OperationFailed(
                                "Failed to read backup file".into(),
                            ));
                            return;
                        }
                    };

                    if supermgr_core::backup::is_encrypted_backup(&data) {
                        let tx_d = tx.clone();
                        let rt_d = rt.clone();
                        prompt_backup_passphrase(
                            &window_p,
                            "Unlock Encrypted Backup",
                            "Import",
                            false,
                            move |passphrase| {
                                let data = data.clone();
                                let tx = tx_d.clone();
                                rt_d.spawn(async move {
                                    match supermgr_core::backup::decrypt_portable_backup(
                                        &data,
                                        &passphrase,
                                    ) {
                                        Ok(plain) => {
                                            let _ =
                                                crate::backup::restore_local_gui_settings(&plain);
                                            match crate::dbus_client::dbus_import_all(plain).await {
                                                Ok(summary) => {
                                                    let _ = tx.send(AppMsg::ShowToast(format!(
                                                        "Import complete: {summary}"
                                                    )));
                                                }
                                                Err(e) => {
                                                    error!("import_all failed: {e}");
                                                    let _ = tx.send(AppMsg::OperationFailed(
                                                        format!("Import failed: {e}"),
                                                    ));
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            let _ = tx.send(AppMsg::OperationFailed(format!(
                                                "Decrypt failed: {e}"
                                            )));
                                        }
                                    }
                                });
                            },
                        );
                    } else {
                        let tx = tx.clone();
                        rt.spawn(async move {
                            let _ = crate::backup::restore_local_gui_settings(&data);
                            match crate::dbus_client::dbus_import_all(data).await {
                                Ok(summary) => {
                                    let _ = tx.send(AppMsg::ShowToast(format!(
                                        "Legacy unencrypted backup imported: {summary}"
                                    )));
                                }
                                Err(e) => {
                                    error!("import_all failed: {e}");
                                    let _ = tx
                                        .send(AppMsg::OperationFailed(format!("Import failed: {e}")));
                                }
                            }
                        });
                    }
                });
            });
        });
    }

    // --- UniFi Cloud (Site Manager) group ---
    let unifi_group = adw::PreferencesGroup::builder()
        .title("UniFi Cloud (Site Manager)")
        .description("Connect to ui.com to monitor all UniFi devices on the Dashboard")
        .build();

    let unifi_key_row = adw::PasswordEntryRow::builder()
        .title("UI.com API Key")
        .build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        if !s.unifi_cloud_api_key.is_empty() {
            unifi_key_row.set_text(&s.unifi_cloud_api_key);
        }
    }
    unifi_group.add(&unifi_key_row);

    {
        let app_settings = Arc::clone(&app_settings);
        unifi_key_row.connect_changed(move |row| {
            let key = row.text().to_string();
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.unifi_cloud_api_key = key;
            s.save();
        });
    }

    // --- Remote Desktop group ---
    let rdp_group = adw::PreferencesGroup::builder()
        .title("Remote Desktop")
        .build();
    let rdp_model = gtk4::StringList::new(&["Auto", "Remmina", "xfreerdp3", "xfreerdp"]);
    let rdp_row = adw::ComboRow::builder()
        .title("RDP Client")
        .subtitle("Which application to use for Remote Desktop connections")
        .model(&rdp_model)
        .build();
    {
        let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
        let idx = match s.rdp_client.as_str() {
            "remmina" => 1,
            "xfreerdp3" => 2,
            "xfreerdp" => 3,
            _ => 0,
        };
        rdp_row.set_selected(idx);
    }
    rdp_group.add(&rdp_row);
    {
        let app_settings = Arc::clone(&app_settings);
        rdp_row.connect_selected_notify(move |row| {
            let client = match row.selected() {
                1 => "remmina",
                2 => "xfreerdp3",
                3 => "xfreerdp",
                _ => "auto",
            };
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.rdp_client = client.to_owned();
            s.save();
        });
    }

    // --- Updates group ---
    //
    // Linux installs build from a git checkout, so "version" means "commit"
    // here, and updating means pull → rebuild → reinstall — all owned by
    // supermgr-update (scripts/update-linux.sh). This page only asks GitHub
    // whether origin/main has moved and, on request, runs that script with
    // its output streamed into a dialog. Mac gets the same feature from
    // Sparkle; this is the source-install equivalent.
    let updates_group = adw::PreferencesGroup::builder()
        .title("Updates")
        .description("This install is built from the git checkout")
        .build();

    let version_row = adw::ActionRow::builder()
        .title("Installed version")
        .subtitle(format!(
            "{} · commit {}",
            crate::update::VERSION,
            crate::update::short_commit()
        ))
        .build();
    updates_group.add(&version_row);

    let check_row = adw::ActionRow::builder()
        .title("Check for updates")
        .subtitle("Compares this build against origin/main on GitHub")
        .build();
    let check_btn = gtk4::Button::builder()
        .label("Check")
        .valign(gtk4::Align::Center)
        .css_classes(["flat"])
        .build();
    check_row.add_suffix(&check_btn);
    updates_group.add(&check_row);

    let install_row = adw::ActionRow::builder()
        .title("Install update")
        .subtitle("Runs supermgr-update: pull, rebuild, reinstall, restart the daemon")
        .build();
    let install_btn = gtk4::Button::builder()
        .label("Update now")
        .valign(gtk4::Align::Center)
        // Enabled by a completed check — updating blind would spend minutes
        // rebuilding before the script can say "nothing to do".
        .sensitive(false)
        .build();
    install_row.add_suffix(&install_btn);
    updates_group.add(&install_row);

    {
        let rt = rt.clone();
        let check_row = check_row.clone();
        let install_btn = install_btn.clone();
        check_btn.connect_clicked(move |btn| {
            btn.set_sensitive(false);
            check_row.set_subtitle("Checking\u{2026}");
            let (utx, urx) = mpsc::channel();
            rt.spawn(async move {
                let _ = utx.send(crate::update::check().await);
            });
            let btn = btn.clone();
            let check_row = check_row.clone();
            let install_btn = install_btn.clone();
            gtk4::glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
                use crate::update::CheckOutcome;
                match urx.try_recv() {
                    Ok(outcome) => {
                        btn.set_sensitive(true);
                        // Enabled on every completed check, not only when
                        // behind: the script itself is the authority (it
                        // answers "nothing to do" when current), and the
                        // GitHub answer can be stale by the time the user
                        // clicks.
                        install_btn.set_sensitive(true);
                        match outcome {
                            CheckOutcome::UpToDate => {
                                check_row.set_subtitle("Up to date with latest release");
                            }
                            CheckOutcome::UpdateAvailable { commits, latest } => {
                                check_row.set_subtitle(&format!(
                                    "{commits} new commit(s) \u{2014} latest: {latest}"
                                ));
                                install_btn.add_css_class("suggested-action");
                            }
                            CheckOutcome::Unknown(reason) => {
                                check_row.set_subtitle(&format!("Cannot tell: {reason}"));
                            }
                        }
                        gtk4::glib::ControlFlow::Break
                    }
                    Err(mpsc::TryRecvError::Empty) => gtk4::glib::ControlFlow::Continue,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        btn.set_sensitive(true);
                        check_row.set_subtitle("Check failed");
                        gtk4::glib::ControlFlow::Break
                    }
                }
            });
        });
    }

    {
        let window = window.clone();
        install_btn.connect_clicked(move |_| {
            show_update_dialog(&window);
        });
    }

    let diagnostics_group = adw::PreferencesGroup::builder()
        .title("Support report")
        .description("Save network and service diagnostics locally. Includes addresses and hostnames; review before sharing.")
        .build();
    let logs_row = adw::SwitchRow::builder()
        .title("Include recent daemon logs")
        .subtitle("Optional: driver output can contain sensitive information")
        .active(false)
        .build();
    diagnostics_group.add(&logs_row);
    let support_row = adw::ActionRow::builder()
        .title("Save Support Report")
        .subtitle("Collect routing, DNS and service status without changing connections")
        .build();
    let support_btn = gtk4::Button::with_label("Save…");
    support_btn.set_valign(gtk4::Align::Center);
    support_row.add_suffix(&support_btn);
    support_row.set_activatable_widget(Some(&support_btn));
    diagnostics_group.add(&support_row);
    {
        let window = window.clone();
        let rt = rt.clone();
        let tx = tx.clone();
        support_btn.connect_clicked(move |button| {
            let include_logs = logs_row.is_active();
            let dialog = gtk4::FileDialog::builder()
                .title("Save Support Report")
                .initial_name("supermanager-support.txt")
                .modal(true)
                .build();
            let rt = rt.clone();
            let tx = tx.clone();
            let button = button.clone();
            dialog.save(Some(&window), gio::Cancellable::NONE, move |result| {
                let Ok(file) = result else { return };
                let Some(path) = file.path() else { return };
                button.set_sensitive(false);
                let (done_tx, done_rx) = mpsc::channel();
                rt.spawn(async move {
                    let report = crate::diagnostics::collect(include_logs).await;
                    let result = crate::backup::write_private(&path, report.as_bytes());
                    let message = match result {
                        Ok(()) => {
                            AppMsg::ShowToast(format!("Support report saved to {}", path.display()))
                        }
                        Err(e) => AppMsg::OperationFailed(format!("Could not save report: {e}")),
                    };
                    let _ = tx.send(message);
                    let _ = done_tx.send(());
                });
                gtk4::glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
                    if matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)) {
                        gtk4::glib::ControlFlow::Continue
                    } else {
                        button.set_sensitive(true);
                        gtk4::glib::ControlFlow::Break
                    }
                });
            });
        });
    }

    // One page per topic, rather than seven groups in one scroller. The
    // groups themselves are untouched — this only decides which page each
    // one is on.
    for (title, icon, groups) in [
        (
            "General",
            "preferences-system-symbolic",
            vec![&appearance_group, &rdp_group],
        ),
        (
            "Security",
            crate::ui::design::icon_name(crate::ui::design::icons::SHIELD),
            vec![&security_group],
        ),
        (
            "Notifications",
            crate::ui::design::icon_name(crate::ui::design::icons::NOTIFICATIONS),
            vec![&notify_group],
        ),
        (
            "Integrations",
            crate::ui::design::icon_name(crate::ui::design::icons::INTEGRATION),
            vec![&unifi_group],
        ),
        (
            "AI",
            "avatar-default-symbolic",
            vec![&codex_group, &console_group, &openai_group],
        ),
        ("Backup", "document-save-symbolic", vec![&backup_group]),
        (
            "Updates",
            "software-update-available-symbolic",
            vec![&updates_group],
        ),
        (
            "Diagnostics",
            "utilities-system-monitor-symbolic",
            vec![&diagnostics_group],
        ),
    ] {
        let page = adw::PreferencesPage::builder()
            .title(title)
            .icon_name(icon)
            .build();
        for group in groups {
            page.add(group);
        }
        dialog.add(&page);
    }

    {
        let app_settings = Arc::clone(&app_settings);
        theme_row.connect_selected_notify(move |row| {
            let scheme = match row.selected() {
                1 => ColorScheme::Light,
                2 => ColorScheme::Dark,
                _ => ColorScheme::Default,
            };
            let adw_scheme = match scheme {
                ColorScheme::Default => adw::ColorScheme::Default,
                ColorScheme::Light => adw::ColorScheme::ForceLight,
                ColorScheme::Dark => adw::ColorScheme::ForceDark,
            };
            adw::StyleManager::default().set_color_scheme(adw_scheme);
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.color_scheme = scheme;
            s.save();
        });
    }

    {
        let app_settings = Arc::clone(&app_settings);
        let window = window.clone();
        opacity_scale.connect_value_changed(move |scale| {
            let val = scale.value() / 100.0;
            window.set_opacity(val);
            let mut s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            s.opacity = val;
            s.save();
        });
    }

    dialog.present(Some(window));
}

/// Modal dialog that runs `supermgr-update --yes` and streams its output.
///
/// The updater is a child process, not in-process logic: the same script a
/// terminal user runs, so the two paths cannot drift. It runs on a terminal
/// of its own, so its install phase asks `sudo` for the password, and the
/// dialog shows a password field when it does. Closing is blocked while it
/// runs — half an update with no output on screen is exactly the "install
/// looks broken" state the installer scripts go out of their way to avoid.
fn show_update_dialog(window: &adw::ApplicationWindow) {
    use crate::update::UpdaterEvent;

    let dialog = adw::Dialog::builder()
        .title("Updating SuperManager")
        .content_width(540)
        .content_height(360)
        .can_close(false)
        .build();

    let view = gtk4::TextView::builder()
        .editable(false)
        .cursor_visible(false)
        .monospace(true)
        .wrap_mode(gtk4::WrapMode::WordChar)
        .left_margin(12)
        .right_margin(12)
        .top_margin(8)
        .bottom_margin(8)
        .build();
    let scroll = gtk4::ScrolledWindow::builder()
        .child(&view)
        .vexpand(true)
        .build();

    let status = gtk4::Label::builder()
        .label("Running supermgr-update \u{2014} pulling, rebuilding, reinstalling\u{2026}")
        .xalign(0.0)
        .wrap(true)
        .margin_start(12)
        .margin_end(12)
        .margin_bottom(12)
        .build();

    // Shown only while sudo waits for the password on the updater's terminal.
    let password_card = crate::ui::design::card("");
    let password_row = adw::PasswordEntryRow::builder()
        .title("Your password (sudo)")
        .build();
    password_card.add(&password_row);
    let cancel_btn = gtk4::Button::builder()
        .label("Cancel")
        .css_classes(["flat"])
        .build();
    let install_btn = gtk4::Button::builder()
        .label("Install")
        .css_classes(["suggested-action", "pill"])
        .build();
    let password_actions = gtk4::Box::new(gtk4::Orientation::Horizontal, 8);
    password_actions.set_halign(gtk4::Align::End);
    password_actions.append(&cancel_btn);
    password_actions.append(&install_btn);
    let password_box = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .spacing(8)
        .margin_start(12)
        .margin_end(12)
        .visible(false)
        .build();
    password_box.append(&password_card);
    password_box.append(&password_actions);

    let content = gtk4::Box::new(gtk4::Orientation::Vertical, 6);
    content.append(&adw::HeaderBar::new());
    content.append(&scroll);
    content.append(&password_box);
    content.append(&status);
    dialog.set_child(Some(&content));
    dialog.present(Some(window));

    let (utx, urx) = mpsc::channel();
    let input = std::rc::Rc::new(crate::update::run_updater(utx));

    let submit = {
        let input = input.clone();
        let password_row = password_row.clone();
        let password_box = password_box.clone();
        let status = status.clone();
        move || {
            let Some(input) = input.as_ref() else { return };
            let password = password_row.text();
            password_row.set_text("");
            password_box.set_visible(false);
            if let Err(err) = input.send_password(&password) {
                if err.kind() == std::io::ErrorKind::PermissionDenied {
                    status.set_label(
                        "Refused to send password because terminal echo was enabled (prompt may have timed out).",
                    );
                } else {
                    status.set_label("The updater is no longer listening.");
                }
                return;
            }
            status.set_label("Installing\u{2026}");
        }
    };
    {
        let submit = submit.clone();
        install_btn.connect_clicked(move |_| submit());
    }
    password_row.connect_entry_activated(move |_| submit());
    {
        let input = input.clone();
        let password_row = password_row.clone();
        let password_box = password_box.clone();
        let status = status.clone();
        cancel_btn.connect_clicked(move |_| {
            password_row.set_text("");
            password_box.set_visible(false);
            status.set_label("Cancelling\u{2026}");
            if let Some(input) = input.as_ref() {
                let _ = input.interrupt();
            }
        });
    }

    let buffer = view.buffer();
    gtk4::glib::timeout_add_local(std::time::Duration::from_millis(100), move || {
        loop {
            match urx.try_recv() {
                Ok(UpdaterEvent::Line(line)) => {
                    let mut end = buffer.end_iter();
                    buffer.insert(&mut end, &strip_ansi(&line));
                    buffer.insert(&mut end, "\n");
                    // Keep the newest line on screen; a build log that has
                    // to be scrolled by hand reads as a hung update.
                    let mark = buffer.create_mark(None, &buffer.end_iter(), false);
                    view.scroll_to_mark(&mark, 0.0, false, 0.0, 1.0);
                    buffer.delete_mark(&mark);
                }
                Ok(UpdaterEvent::PasswordPrompt) => {
                    status.set_label("Built. Enter your password to install it.");
                    password_box.set_visible(true);
                    password_row.grab_focus();
                }
                Ok(UpdaterEvent::Done(ok)) => {
                    password_box.set_visible(false);
                    dialog.set_can_close(true);
                    status.set_label(if ok {
                        "Done. The daemon is already running the new version \u{2014} \
                         restart SuperManager to update this window too."
                    } else {
                        "The update did not complete \u{2014} see the output above."
                    });
                    return gtk4::glib::ControlFlow::Break;
                }
                Err(mpsc::TryRecvError::Empty) => return gtk4::glib::ControlFlow::Continue,
                Err(mpsc::TryRecvError::Disconnected) => {
                    password_box.set_visible(false);
                    dialog.set_can_close(true);
                    status.set_label("The updater stopped unexpectedly.");
                    return gtk4::glib::ControlFlow::Break;
                }
            }
        }
    });
}

/// Drop ANSI escape sequences from a line of script output.
///
/// The install scripts colour their output for terminals; a `GtkTextView`
/// would render the raw `\x1b[1m` bytes instead. Skips from each escape
/// character to the letter that terminates a CSI sequence.
fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            for c2 in chars.by_ref() {
                if c2.is_ascii_alphabetic() {
                    break;
                }
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Small dialog to set or change the master password.
fn show_change_password_dialog(
    window: &adw::ApplicationWindow,
    app_settings: Arc<Mutex<AppSettings>>,
) {
    let has_pw = crate::master_password::is_set();

    let dialog = adw::Dialog::builder()
        .title(if has_pw {
            "Change Password"
        } else {
            "Set Password"
        })
        .content_width(340)
        .build();

    let group = adw::PreferencesGroup::new();

    let current_row = adw::PasswordEntryRow::builder()
        .title("Current Password")
        .build();
    if has_pw {
        group.add(&current_row);
    }

    let new_row = adw::PasswordEntryRow::builder()
        .title("New Password")
        .build();
    group.add(&new_row);

    let confirm_row = adw::PasswordEntryRow::builder()
        .title("Confirm New Password")
        .build();
    group.add(&confirm_row);

    let status = gtk4::Label::builder()
        .css_classes(["error"])
        .wrap(true)
        .visible(false)
        .build();

    let save_btn = gtk4::Button::builder()
        .label("Save")
        .css_classes(["suggested-action", "pill"])
        .halign(gtk4::Align::Center)
        .margin_top(12)
        .build();

    let header = adw::HeaderBar::new();
    let vbox = gtk4::Box::builder()
        .orientation(gtk4::Orientation::Vertical)
        .margin_start(12)
        .margin_end(12)
        .margin_bottom(12)
        .spacing(12)
        .build();
    vbox.append(&header);
    vbox.append(&group);
    vbox.append(&status);
    vbox.append(&save_btn);
    dialog.set_child(Some(&vbox));

    {
        let app_settings = Arc::clone(&app_settings);
        let current_row = current_row.clone();
        let new_row = new_row.clone();
        let confirm_row = confirm_row.clone();
        let status = status.clone();
        let dialog = dialog.clone();
        save_btn.connect_clicked(move |_| {
            let s = app_settings.lock().unwrap_or_else(|e| e.into_inner());
            let has = crate::master_password::is_set();
            if has {
                let cur = current_row.text().to_string();
                if !crate::master_password::verify(&cur) {
                    status.set_text("Current password is incorrect.");
                    status.set_visible(true);
                    return;
                }
            }
            drop(s);

            let new_pw = new_row.text().to_string();
            let confirm = confirm_row.text().to_string();
            if new_pw.is_empty() {
                status.set_text("New password cannot be empty.");
                status.set_visible(true);
                return;
            }
            if new_pw != confirm {
                status.set_text("Passwords do not match.");
                status.set_visible(true);
                return;
            }
            if let Err(e) = crate::master_password::set(&new_pw) {
                status.set_text(&format!("Could not save password: {e}"));
                status.set_visible(true);
                return;
            }
            dialog.close();
        });
    }

    dialog.present(Some(window));
}
