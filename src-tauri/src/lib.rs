use tauri::{
    menu::{MenuBuilder, MenuItemBuilder},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};

mod agents;
mod audit;
mod command_guard;
mod commands;
mod db;
mod diff_review;
mod firewall_control;
mod network_guard;
mod policy;
mod privilege;
mod process_guard;
mod scanner;
mod secret_shield;
mod service_control;
mod session;
mod utils;

#[cfg(test)]
mod stage5_tests;

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let state = db::init_app_state(app.handle())?;
            app.manage(state);
            setup_tray(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::detect_agents,
            commands::list_agents,
            commands::add_agent,
            commands::update_agent,
            commands::remove_agent,
            commands::launch_agent,
            commands::stop_agent,
            commands::start_guard,
            commands::stop_guard,
            commands::exit_app,
            commands::minimize_to_tray,
            commands::get_guard_status,
            commands::reload_guard_policy,
            commands::list_pending_approvals,
            commands::decide_pending_approval,
            commands::list_active_sessions,
            commands::get_session_detail,
            commands::check_admin_privileges,
            commands::install_agentwall_service,
            commands::uninstall_agentwall_service,
            commands::start_agentwall_service,
            commands::stop_agentwall_service,
            commands::restart_agentwall_service,
            commands::enable_service_autostart,
            commands::disable_service_autostart,
            commands::get_agentwall_service_status,
            commands::get_app_settings,
            commands::update_app_setting,
            commands::list_process_events,
            commands::refresh_process_snapshot,
            commands::get_process_tree,
            commands::get_active_protected_processes,
            commands::list_protection_capabilities,
            commands::refresh_protection_capabilities,
            commands::get_advanced_protection_snapshot,
            commands::list_command_events,
            commands::list_network_events,
            commands::list_firewall_rules,
            commands::create_firewall_rule,
            commands::remove_firewall_rule,
            commands::list_projects,
            commands::add_project,
            commands::remove_project,
            commands::update_project_policy,
            commands::get_current_project,
            commands::set_current_project,
            commands::list_audit_events,
            commands::get_audit_event,
            commands::create_audit_event,
            commands::update_audit_event_result,
            commands::approve_event,
            commands::deny_event,
            commands::sandbox_event,
            commands::clear_audit_events,
            commands::scan_project_secrets,
            commands::list_secret_findings,
            commands::redact_text,
            commands::is_sensitive_path,
            commands::create_secret_access_event,
            commands::scan_prompt_injection,
            commands::list_prompt_findings,
            commands::scan_git_diff,
            commands::list_diff_findings,
            commands::list_policies,
            commands::update_policy,
            commands::export_audit_json,
            commands::export_audit_html,
            commands::get_dashboard_summary,
            commands::analyze_command,
            commands::create_command_event,
            commands::analyze_network_request,
            commands::create_network_event
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

fn setup_tray(app: &mut tauri::App) -> tauri::Result<()> {
    let show = MenuItemBuilder::with_id("show", "显示 AgentWall").build(app)?;
    let quit = MenuItemBuilder::with_id("quit", "退出").build(app)?;
    let menu = MenuBuilder::new(app)
        .item(&show)
        .separator()
        .item(&quit)
        .build()?;

    let icon = app.default_window_icon().cloned();
    let mut builder = TrayIconBuilder::with_id("agentwall")
        .menu(&menu)
        .tooltip("AgentWall 正在运行")
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main_window(app),
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main_window(tray.app_handle());
            }
        });

    if let Some(icon) = icon {
        builder = builder.icon(icon);
    }

    let tray = builder.build(app)?;
    app.manage(tray);
    Ok(())
}

fn show_main_window(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.set_skip_taskbar(false);
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}
