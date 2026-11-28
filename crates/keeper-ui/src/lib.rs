//! UI-agnostic `WorkspaceService` facade and DTOs bridging the Rust backend crates to the
//! Tauri v2 desktop shell (`src-tauri`) and frontend (`ui/`).

/// Crate identifier for the UI workspace service facade.
pub const UI_CRATE_NAME: &str = "keeper-ui";

#[cfg(test)]
mod tests {
    use super::UI_CRATE_NAME;

    #[test]
    fn ui_crate_smoke() {
        assert_eq!(UI_CRATE_NAME, "keeper-ui");
    }
}
