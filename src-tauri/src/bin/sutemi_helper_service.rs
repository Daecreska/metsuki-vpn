#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let code = sutemi_lib::helper_service::run_helper_service_entry();
    std::process::exit(code);
}
