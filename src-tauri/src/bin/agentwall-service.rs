use std::{
    ffi::OsString,
    fs,
    sync::mpsc,
    time::Duration,
};

use serde_json::json;
use windows_service::{
    define_windows_service,
    service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    },
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

const SERVICE_NAME: &str = "AgentWallService";

define_windows_service!(ffi_service_main, service_main);

fn main() {
    if std::env::args().any(|arg| arg == "--console") {
        let _ = run_loop(None);
        return;
    }

    if let Err(error) = service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
        eprintln!("AgentWall Service 启动失败：{error}");
        std::process::exit(1);
    }
}

fn service_main(_args: Vec<OsString>) {
    if let Err(error) = run_service() {
        let _ = write_heartbeat(false, Some(error));
    }
}

fn run_service() -> Result<(), String> {
    let (shutdown_tx, shutdown_rx) = mpsc::channel();
    let status_handle = service_control_handler::register(SERVICE_NAME, move |control_event| {
        match control_event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = shutdown_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    })
    .map_err(|e| format!("注册 Service 控制处理器失败：{e}"))?;

    status_handle
        .set_service_status(running_status())
        .map_err(|e| format!("设置 Service 运行状态失败：{e}"))?;

    run_loop(Some(shutdown_rx))?;

    status_handle
        .set_service_status(stopped_status())
        .map_err(|e| format!("设置 Service 停止状态失败：{e}"))?;
    Ok(())
}

fn run_loop(shutdown_rx: Option<mpsc::Receiver<()>>) -> Result<(), String> {
    loop {
        write_heartbeat(true, None)?;
        if let Some(rx) = shutdown_rx.as_ref() {
            if rx.recv_timeout(Duration::from_secs(5)).is_ok() {
                break;
            }
        } else {
            std::thread::sleep(Duration::from_secs(5));
        }
    }
    write_heartbeat(false, None)?;
    Ok(())
}

fn write_heartbeat(running: bool, last_error: Option<String>) -> Result<(), String> {
    let path = heartbeat_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("创建 Service 数据目录失败：{e}"))?;
    }
    let content = json!({
        "service_name": SERVICE_NAME,
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "running": running,
        "updated_at": chrono::Utc::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        "last_error": last_error,
    });
    fs::write(path, content.to_string()).map_err(|e| format!("写入 Service 心跳失败：{e}"))?;
    Ok(())
}

fn heartbeat_path() -> std::path::PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".to_string());
    std::path::PathBuf::from(base).join("AgentWall").join("service-heartbeat.json")
}

fn running_status() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn stopped_status() -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}
