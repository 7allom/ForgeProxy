---
trigger: model_decision
description: Quality, layout, scroll-safety, theming, and testing checklist for ForgeProxy egui/eframe UI code.
---

# ForgeProxy UI & Rust Quality Checklist

Apply this checklist when modifying `theme`, `editor`, `viewer`, `state`, `actions`, `hotkeys`, `menus`, `windows`, or any `ui_*` module.

## Layout & Scroll Stability (`egui 0.31`)
- **`TopBottomPanel::bottom` drift guard:** `TopBottomPanel::show_inside` persists `inner_response.response.rect` every frame. Any resizable bottom pane whose inner content is shorter than `panel_rect` will shrink frame-by-frame until hitting `min_height`. Always either:
  - wrap the body in `egui::ScrollArea::vertical().scroll_bar_visibility(ScrollBarVisibility::VisibleWhenNeeded).auto_shrink([false, false])`, or
  - call `ui.set_min_height(ui.max_rect().height())` when rendering empty/placeholder states.
- **No clipping or overflow:** Ensure horizontal toolbars wrap or use `ScrollArea::horizontal()` at narrow window widths; avoid hardcoded pixel widths that clip labels.

## Theming, Fonts & Accessibility
- Use `Palette` and shared widget helpers in `theme` exclusively; never introduce raw `Color32::from_rgb(...)` hex literals outside `theme`.
- Verify both dark and light themes maintain readable contrast.
- Remember bundled `assets/fonts/NotoSans-Regular.ttf` lacks Unicode arrows (`← ↑ → ↓ ⇄`) and geometric shapes (`▾ ▷ ■ ● ✓`); use ASCII arrows or vector-painted icons.
- Use `egui::Modifiers::COMMAND` for cross-platform shortcuts (`Ctrl` on Linux/Windows, `Cmd` on macOS).

## Verification
- Add or update `egui_kittest` regression tests for layout, splitter, or interaction fixes.
- Run `RUSTFLAGS="-D warnings" cargo clippy --all-targets --locked` and `cargo test --locked`.
