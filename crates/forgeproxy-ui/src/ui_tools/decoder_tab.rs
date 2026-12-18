use super::*;

// ---- Decoder (picture-20) -----------------------------------------------
/// Raw bytes behind the Decoder blocks. A block's text is a `String`, so binary results
/// (GZIP) don't survive being stored there; the exact bytes are kept here, in egui memory,
/// next to `app.dec_blocks`. A cached entry is only used while its block's text is still
/// the text it produced, so editing a block by hand falls back to the typed text.
#[derive(Clone, Default)]
struct DecRaw {
    bytes: Vec<Option<Vec<u8>>>,
    /// Block index and message of the last action that produced nothing.
    error: Option<(usize, String)>,
}

impl DecRaw {
    fn data(&self, i: usize, block: &DecBlock) -> Vec<u8> {
        match self.bytes.get(i) {
            Some(Some(raw)) if String::from_utf8_lossy(raw) == block.text => raw.clone(),
            _ => block.text.as_bytes().to_vec(),
        }
    }
}

/// A new output block; results that aren't valid UTF-8 open in the Hex view.
fn dec_output(out: Vec<u8>, label: String) -> (DecBlock, Vec<u8>) {
    let binary = std::str::from_utf8(&out).is_err();
    let block = DecBlock { text: String::from_utf8_lossy(&out).into_owned(), hex: binary, label: Some(label) };
    (block, out)
}

fn hex_dump(data: &[u8]) -> String {
    data.chunks(16).enumerate()
        .map(|(n, c)| format!("{:08x}  {}", n * 16, c.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")))
        .collect::<Vec<_>>().join("\n")
}

/// Format raw bytes as space-separated hex pairs (for Box 1's editable Hex view).
pub fn format_hex_bytes(data: &[u8]) -> String {
    data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Parse formatted or unformatted hex text (e.g. `"61 64 6d"`, `"61646d"`, or hex dump lines) into bytes.
pub fn parse_hex_input(input: &str) -> Result<Vec<u8>, String> {
    let mut cleaned = String::with_capacity(input.len());
    for line in input.lines() {
        let rest = if line.len() >= 10
            && line.as_bytes()[..8].iter().all(|b| b.is_ascii_hexdigit())
            && line.as_bytes().get(8..10) == Some(b"  ")
        {
            &line[10..]
        } else {
            line
        };
        for ch in rest.chars() {
            if !ch.is_whitespace() {
                cleaned.push(ch);
            }
        }
    }
    if cleaned.is_empty() {
        return Ok(Vec::new());
    }
    if !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Invalid hex sequence".into());
    }
    if cleaned.len() % 2 != 0 {
        return Err("Invalid hex sequence (odd number of hex digits)".into());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let bytes = cleaned.as_bytes();
    let mut k = 0;
    while k < bytes.len() {
        let pair = std::str::from_utf8(&bytes[k..k + 2]).map_err(|_| "Invalid hex sequence".to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|_| "Invalid hex sequence".to_string())?;
        out.push(val);
        k += 2;
    }
    Ok(out)
}

/// Re-run existing downstream Decoder stages (`start..N`) so upstream edits update live
/// and invalid intermediate inputs clear stale downstream output rather than showing old data.
pub fn recompute_decoder_pipeline_from(app: &mut App, start: usize) {
    let n = app.dec_blocks.len();
    if app.dec_raw.len() < n {
        app.dec_raw.resize(n, Vec::new());
    }
    let mut failed = false;
    for j in start.max(1)..n {
        if failed {
            app.dec_blocks[j].hex = false;
            app.dec_blocks[j].text.clear();
            app.dec_raw[j].clear();
            continue;
        }
        let prev = app.dec_raw[j - 1].clone();
        let Some(lbl) = app.dec_blocks[j].label.clone() else { continue };
        let computed = if let Some(name) = lbl.strip_prefix("Decoded as ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .and_then(|&c| decoder_ops::decode(c, &prev))
        } else if let Some(name) = lbl.strip_prefix("Encoded as ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .map(|&c| decoder_ops::encode(c, &prev))
        } else if let Some(name) = lbl.strip_suffix(" hash") {
            decoder_ops::Hash::ALL
                .iter()
                .find(|h| h.label() == name)
                .map(|&h| decoder_ops::hash(h, &prev))
        } else if let Some(name) = lbl.strip_prefix("HMAC-") {
            decoder_ops::Hash::ALL
                .iter()
                .find(|h| h.label() == name)
                .map(|&h| decoder_ops::hmac(h, app.dec_hmac_key.as_bytes(), &prev))
        } else if let Some(name) = lbl.strip_prefix("Smart decode: ") {
            decoder_ops::Codec::ALL
                .iter()
                .find(|c| c.label() == name)
                .and_then(|&c| decoder_ops::decode(c, &prev))
        } else {
            None
        };
        if let Some(out) = computed {
            app.dec_blocks[j].hex = std::str::from_utf8(&out).is_err();
            app.dec_blocks[j].text = String::from_utf8_lossy(&out).into_owned();
            app.dec_raw[j] = out;
        } else {
            failed = true;
            app.dec_blocks[j].hex = false;
            app.dec_blocks[j].text.clear();
            app.dec_raw[j].clear();
        }
    }
}

/// Re-run existing downstream Decoder stages (`1..N`) from `app.dec_raw[0]` so edits in Box 1 update live.
pub fn recompute_decoder_pipeline(app: &mut App) {
    recompute_decoder_pipeline_from(app, 1);
}

/// Apply an edit to Box 1's hex input, updating `app.dec_raw[0]` and live downstream stages when valid.
pub fn apply_box1_hex_edit(app: &mut App) {
    match parse_hex_input(&app.dec_hex_input) {
        Ok(bytes) => {
            app.dec_hex_error = None;
            if app.dec_raw.is_empty() {
                app.dec_raw.push(Vec::new());
            }
            app.dec_raw[0] = bytes.clone();
            if !app.dec_blocks.is_empty() {
                app.dec_blocks[0].text = String::from_utf8_lossy(&bytes).into_owned();
            }
            recompute_decoder_pipeline(app);
        }
        Err(err) => {
            app.dec_hex_error = Some(err);
        }
    }
}

/// Confirmation message for deleting Decoder stage `idx` out of `total_stages`.
pub fn decoder_delete_message(idx: usize, total_stages: usize) -> String {
    let count = total_stages.saturating_sub(idx);
    if idx == 0 {
        "Reset Decoder? This will clear all input and remove all transformation stages.".into()
    } else if count > 1 {
        format!(
            "Delete this stage? This will also remove the {} subsequent transformation(s) below it.",
            count - 1
        )
    } else {
        "Remove this transformation stage?".into()
    }
}

pub fn decoder(app: &mut App, ui: &mut Ui, p: &Palette) {
    sub_tabs(ui, p, Tab::Decoder.sub_views(), &mut app.dec_view);
    if app.dec_view == 1 {
        jwt_inspector(app, ui, p);
        return;
    }
    ui.add_space(4.0);
    // a JWT in any block: offer the inspector
    if let Some(token) = app.dec_blocks.iter().map(|b| b.text.trim()).find(|t| crate::codec::is_jwt(t)).map(String::from) {
        theme::banner_frame(p).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("JSON Web Token detected.").color(p.text));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if theme::primary_button(ui, p, "Inspect JWT").clicked() {
                        app.jwt_input = token;
                        app.dec_view = 1;
                    }
                });
            });
        });
        ui.add_space(4.0);
    }
    let raw_id = egui::Id::new(("decoder_raw", app.global.project_epoch));
    let mut raw: DecRaw = ui.data(|d| d.get_temp(raw_id)).unwrap_or_default();
    if app.project.dec_raw.len() < app.project.dec_blocks.len() {
        app.project.dec_raw.resize(app.project.dec_blocks.len(), Vec::new());
    }
    ui.horizontal(|ui| {
        ui.label(RichText::new("HMAC key").size(theme::FONT_CAPTION).color(p.disabled));
        if ui
            .add(
                egui::TextEdit::singleline(&mut app.dec_hmac_key)
                    .desired_width(240.0)
                    .font(FontId::monospace(theme::FONT_CODE))
                    .hint_text("Secret key for HMAC stages"),
            )
            .changed()
        {
            recompute_decoder_pipeline(app);
            raw.bytes.resize(app.dec_blocks.len(), None);
            for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                raw.bytes[idx] = Some(b.clone());
            }
        }
    });
    ui.add_space(4.0);
    let mut action: Option<(usize, Result<Vec<(DecBlock, Vec<u8>)>, String>)> = None;
    let mut open_jwt: Option<String> = None;
    let n = app.dec_blocks.len();
    egui::ScrollArea::vertical().id_salt("decoder_stages").auto_shrink([false, false]).show(ui, |ui| {
        for i in 0..n {
            let is_last = i + 1 == n;
            let data = if i == 0 && !app.dec_raw[0].is_empty() && (app.dec_blocks[0].hex || String::from_utf8_lossy(&app.dec_raw[0]) == app.dec_blocks[0].text) {
                app.dec_raw[0].clone()
            } else {
                raw.data(i, &app.dec_blocks[i])
            };
            let has_input = !data.is_empty();
            ui.horizontal_top(|ui| {
                let left_w = (ui.available_width() - 210.0).max(160.0);
                ui.vertical(|ui| {
                    ui.set_width(left_w);
                    ui.horizontal(|ui| {
                        if let Some(lbl) = app.dec_blocks[i].label.clone() {
                            // Derive stage label colour from the active palette so Dark<->Light
                            // theme switches never leave stale low-contrast colours behind.
                            let lbl_col = if lbl.starts_with("Encoded") {
                                p.ed_header_name
                            } else if lbl.starts_with("HMAC-") || lbl.ends_with(" hash") {
                                p.ed_param_name
                            } else {
                                p.ed_param_value
                            };
                            ui.label(RichText::new(lbl).size(theme::FONT_CAPTION).color(lbl_col));
                        } else {
                            ui.label(RichText::new("Input").size(theme::FONT_CAPTION).color(p.disabled));
                        }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.spacing_mut().item_spacing.x = 6.0;
                            let hover = if i == 0 { "Reset Decoder pipeline" } else { "Delete transformation stage" };
                            let (xr, xs) = ui.allocate_exact_size(egui::vec2(18.0, 18.0), egui::Sense::click());
                            if xs.hovered() {
                                ui.painter().rect_filled(xr, egui::CornerRadius::same(p.corner), p.hover);
                            }
                            ui.painter().text(xr.center(), egui::Align2::CENTER_CENTER, "×", FontId::proportional(theme::FONT_UI), if xs.hovered() { p.strong } else { p.disabled });
                            if xs.on_hover_text(hover).clicked() {
                                app.decoder_pending_delete = Some(i);
                            }
                            if theme::compact_button(ui, p, "Copy", has_input)
                                .on_hover_text("Copy this stage's output to clipboard")
                                .clicked()
                            {
                                let copied = if app.dec_blocks[i].hex {
                                    format_hex_bytes(&data)
                                } else {
                                    app.dec_blocks[i].text.clone()
                                };
                                ui.ctx().copy_text(copied);
                                theme::push_toast(ui.ctx(), theme::NoticeKind::Success, "Copied stage output");
                            }
                            ui.label(
                                RichText::new(format!("{} B", data.len()))
                                    .size(theme::FONT_CAPTION)
                                    .monospace()
                                    .color(p.disabled),
                            );
                        });
                    });
                    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
                        egui::ScrollArea::vertical().id_salt(("dec_box_scroll", i)).max_height(140.0).auto_shrink([false, true]).show(ui, |ui| {
                            if app.dec_blocks[i].hex {
                                if i == 0 {
                                    if app.dec_hex_input.is_empty() && !data.is_empty() && app.dec_hex_error.is_none() {
                                        app.dec_hex_input = format_hex_bytes(&data);
                                    }
                                    if ui
                                        .add(
                                            egui::TextEdit::multiline(&mut app.dec_hex_input)
                                                .id_salt(("dec_hex", i))
                                                .desired_rows(4)
                                                .desired_width(f32::INFINITY)
                                                .font(FontId::monospace(theme::FONT_CODE))
                                                .frame(false)
                                                .hint_text("61 64 6d 69 6e"),
                                        )
                                        .changed()
                                    {
                                        apply_box1_hex_edit(app);
                                        if app.dec_hex_error.is_none() {
                                            raw.bytes.resize(app.dec_blocks.len(), None);
                                            for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                                                raw.bytes[idx] = Some(b.clone());
                                            }
                                        }
                                    }
                                } else {
                                    let shown_len = data.len().min(crate::viewer::HEX_LIMIT);
                                    let mut hex = hex_dump(&data[..shown_len]);
                                    if data.len() > shown_len {
                                        hex.push_str(&format!(
                                            "\n… truncated ({} of {} bytes shown)",
                                            shown_len,
                                            data.len()
                                        ));
                                    }
                                    let mut hex_view: &str = &hex;
                                    ui.add(
                                        egui::TextEdit::multiline(&mut hex_view)
                                            .id_salt(("dec_hex_ro", i))
                                            .desired_rows(4)
                                            .desired_width(f32::INFINITY)
                                            .font(FontId::monospace(theme::FONT_CODE))
                                            .frame(false),
                                    );
                                }
                            } else {
                                let resp = ui.add(
                                    egui::TextEdit::multiline(&mut app.dec_blocks[i].text)
                                        .id_salt(("dec_text", i))
                                        .desired_rows(4)
                                        .desired_width(f32::INFINITY)
                                        .font(FontId::monospace(theme::FONT_CODE))
                                        .frame(false),
                                );
                                if resp.changed() {
                                    let bytes = app.dec_blocks[i].text.as_bytes().to_vec();
                                    app.dec_raw[i] = bytes.clone();
                                    if i == 0 {
                                        app.dec_hex_input = format_hex_bytes(&bytes);
                                        app.dec_hex_error = None;
                                    }
                                    recompute_decoder_pipeline_from(app, i + 1);
                                    raw.bytes.resize(app.dec_blocks.len(), None);
                                    for (idx, b) in app.dec_raw.iter().enumerate().take(app.dec_blocks.len()) {
                                        raw.bytes[idx] = Some(b.clone());
                                    }
                                }
                            }
                        });
                    });
                    if i == 0 && app.dec_blocks[0].hex {
                        if let Some(err) = &app.dec_hex_error {
                            ui.label(RichText::new(err).size(theme::FONT_CAPTION).color(p.error));
                        }
                    }
                });
                ui.vertical(|ui| {
                    ui.set_max_width(196.0);
                    let was_hex = app.dec_blocks[i].hex;
                    ui.horizontal(|ui| {
                        ui.radio_value(&mut app.dec_blocks[i].hex, false, "Text");
                        ui.radio_value(&mut app.dec_blocks[i].hex, true, "Hex");
                    });
                    if i == 0 && !was_hex && app.dec_blocks[0].hex {
                        app.dec_hex_input = format_hex_bytes(&data);
                        app.dec_hex_error = None;
                    } else if i == 0 && was_hex && !app.dec_blocks[0].hex {
                        app.dec_hex_error = None;
                    }
                    ui.add_enabled_ui(has_input, |ui| {
                        egui::ComboBox::from_id_salt(("dec", i)).width(190.0).height(320.0).selected_text("Decode as …").show_ui(ui, |ui| {
                            for cc in decoder_ops::Codec::ALL {
                                if ui.selectable_label(false, cc.label()).clicked() {
                                    let result = match decoder_ops::decode(cc, &data) {
                                        Some(out) => Ok(vec![dec_output(out, format!("Decoded as {}", cc.label()))]),
                                        None if matches!(
                                            cc,
                                            decoder_ops::Codec::Gzip
                                                | decoder_ops::Codec::Deflate
                                                | decoder_ops::Codec::Zlib
                                                | decoder_ops::Codec::Brotli
                                        ) =>
                                        {
                                            Err(format!("Not valid {} input, or it decompresses to more than 32 MiB.", cc.label()))
                                        }
                                        None => Err(format!("Not valid {} input.", cc.label())),
                                    };
                                    action = Some((i, result));
                                }
                            }
                            ui.separator();
                            if ui.selectable_label(false, "JWT").on_hover_text("Open in the JWT Inspector").clicked() {
                                let text = String::from_utf8_lossy(&data).trim().to_string();
                                match crate::codec::parse_jwt_detailed(&text) {
                                    Ok(_) => open_jwt = Some(text),
                                    Err(e) => action = Some((i, Err(format!("Not a JWT: {e}")))),
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("enc", i)).width(190.0).height(320.0).selected_text("Encode as …").show_ui(ui, |ui| {
                            for cc in decoder_ops::Codec::ALL {
                                if ui.selectable_label(false, cc.label()).clicked() {
                                    let out = decoder_ops::encode(cc, &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("Encoded as {}", cc.label()))])));
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("hash", i)).width(190.0).height(320.0).selected_text("Hash …").show_ui(ui, |ui| {
                            for h in decoder_ops::Hash::ALL {
                                if ui.selectable_label(false, h.label()).clicked() {
                                    let out = decoder_ops::hash(h, &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("{} hash", h.label()))])));
                                }
                            }
                        });
                        egui::ComboBox::from_id_salt(("hmac", i)).width(190.0).height(320.0).selected_text("HMAC …").show_ui(ui, |ui| {
                            for h in decoder_ops::Hash::ALL {
                                if ui.selectable_label(false, format!("HMAC-{}", h.label())).clicked() {
                                    let out = decoder_ops::hmac(h, app.dec_hmac_key.as_bytes(), &data);
                                    action = Some((i, Ok(vec![dec_output(out, format!("HMAC-{}", h.label()))])));
                                }
                            }
                        });
                        if is_last && ui.add(
                            egui::Button::new(RichText::new("Smart decode").size(theme::FONT_UI).color(p.text))
                                .fill(p.header)
                                .stroke(Stroke::new(1.0_f32, p.border_subtle))
                                .corner_radius(egui::CornerRadius::same(p.corner))
                                .min_size(egui::vec2(190.0, theme::CONTROL_H)),
                        ).clicked() {
                            let layers: Vec<_> = decoder_ops::smart_decode(&data)
                                .into_iter()
                                .map(|(cc, out)| dec_output(out, format!("Smart decode: {}", cc.label())))
                                .collect();
                            let result = if layers.is_empty() { Err("No encoding recognised.".to_string()) } else { Ok(layers) };
                            action = Some((i, result));
                        }
                    });
                    if let Some((at, msg)) = &raw.error {
                        if *at == i {
                            ui.add(egui::Label::new(RichText::new(msg).size(theme::FONT_CAPTION).color(p.error)).wrap());
                        }
                    }
                });
            });
            ui.add_space(4.0);
        }
    });
    if let Some((i, result)) = action {
        raw.bytes.resize(app.project.dec_blocks.len(), None);
        app.project.dec_raw.resize(app.project.dec_blocks.len(), Vec::new());
        match result {
            Ok(layers) => {
                // keep block i's exact bytes so the next layer works on them, not on lossy text
                let input = if i == 0 && !app.dec_raw[0].is_empty() && (app.dec_blocks[0].hex || String::from_utf8_lossy(&app.dec_raw[0]) == app.dec_blocks[0].text) {
                    app.dec_raw[0].clone()
                } else {
                    raw.data(i, &app.dec_blocks[i])
                };
                raw.bytes[i] = Some(input.clone());
                app.dec_raw[i] = input;
                app.dec_blocks.truncate(i + 1);
                raw.bytes.truncate(i + 1);
                app.dec_raw.truncate(i + 1);
                for (block, bytes) in layers {
                    app.dec_blocks.push(block);
                    raw.bytes.push(Some(bytes.clone()));
                    app.dec_raw.push(bytes);
                }
                raw.error = None;
            }
            Err(msg) => raw.error = Some((i, msg)),
        }
    }
    if let Some(idx) = app.decoder_pending_delete {
        let total_stages = app.dec_blocks.len();
        if idx >= total_stages {
            app.decoder_pending_delete = None;
        } else {
            let title = if idx == 0 { "Reset Decoder" } else { "Delete Transformation Stage" };
            let msg = decoder_delete_message(idx, total_stages);
            let mut do_cancel = false;
            let mut do_delete = false;
            let modal = egui::Modal::new(egui::Id::new("decoder_delete_confirm")).show(ui.ctx(), |ui| {
                ui.set_width(theme::modal_width(ui.ctx(), 380.0));
                ui.label(bold(title, theme::FONT_TITLE).color(p.strong));
                ui.add_space(8.0);
                ui.add(egui::Label::new(RichText::new(msg).color(p.text)).wrap());
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let del_btn = egui::Button::new(bold("Delete", theme::FONT_UI).color(theme::text_on(p.error)))
                        .fill(p.error)
                        .stroke(Stroke::NONE)
                        .corner_radius(egui::CornerRadius::same(p.corner))
                        .min_size(egui::vec2(72.0, theme::CONTROL_H));
                    if ui.add(del_btn).clicked() {
                        do_delete = true;
                    }
                    if theme::plain_button(ui, p, "Cancel", true).clicked() {
                        do_cancel = true;
                    }
                });
            });
            if modal.should_close() {
                do_cancel = true;
            }
            if do_cancel {
                app.decoder_pending_delete = None;
            } else if do_delete {
                if idx == 0 {
                    raw.bytes.clear();
                    raw.error = None;
                } else {
                    raw.bytes.truncate(idx);
                    if raw.error.as_ref().is_some_and(|(at, _)| *at >= idx) {
                        raw.error = None;
                    }
                }
                app.confirm_decoder_delete(idx);
            }
        }
    }
    ui.data_mut(|d| d.insert_temp(raw_id, raw));
    if let Some(token) = open_jwt {
        app.jwt_input = token;
        app.dec_view = 1;
    }
}

/// Token text coloured by part; the dots stay in the normal text colour.
fn jwt_layout(text: &str, colors: [Color32; 3], dot: Color32, size: f32) -> egui::text::LayoutJob {
    let mut job = egui::text::LayoutJob::default();
    let fmt = |c: Color32| egui::TextFormat { font_id: FontId::monospace(size), color: c, ..Default::default() };
    for (i, part) in text.split('.').enumerate() {
        if i > 0 {
            job.append(".", 0.0, fmt(dot));
        }
        job.append(part, 0.0, fmt(colors[i.min(2)]));
    }
    job
}

/// Read-only, selectable JSON viewer with syntax highlighting and bounded scroll so Header and Payload share height.
fn json_view(ui: &mut Ui, p: &Palette, id: &str, title: &str, color: Color32, json: &str, pane_h: f32) {
    ui.horizontal(|ui| {
        ui.label(bold(title, theme::FONT_UI).color(color));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if theme::compact_button(ui, p, "Copy", !json.is_empty())
                .on_hover_text(format!("Copy {title} JSON"))
                .clicked()
            {
                ui.ctx().copy_text(json.to_owned());
                theme::push_toast(ui.ctx(), theme::NoticeKind::Success, format!("Copied JWT {title}"));
            }
        });
    });
    ui.add_space(2.0);
    let rows = (pane_h / 18.0).floor().max(8.0) as usize;
    theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        egui::ScrollArea::vertical()
            .id_salt((id, "scroll"))
            .max_height(pane_h)
            .min_scrolled_height(pane_h)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let mut text: &str = json;
                let mut layouter = |ui: &Ui, s: &str, wrap: f32| {
                    let mut job = crate::viewer::pretty_job(p, s, crate::viewer::BodyKind::Json, theme::FONT_CODE);
                    job.wrap.max_width = wrap;
                    ui.fonts(|f| f.layout_job(job))
                };
                ui.add(
                    egui::TextEdit::multiline(&mut text)
                        .id_salt(id)
                        .font(FontId::monospace(theme::FONT_CODE))
                        .frame(false)
                        .desired_width(f32::INFINITY)
                        .desired_rows(rows)
                        .layouter(&mut layouter),
                );
            });
    });
}

fn jwt_inspector(app: &mut App, ui: &mut Ui, p: &Palette) {
    let colors = [p.jwt_header, p.jwt_payload, p.jwt_sig];
    let outer_h = ui.available_height();
    egui::ScrollArea::vertical().id_salt("jwt_page").auto_shrink([false, false]).show(ui, |ui| {
        ui.set_max_width(ui.available_width());
        let page_top = ui.cursor().top();
        ui.add_space(6.0);
        theme::section_title(ui, p, "JWT Inspector", "Decoded locally without verifying the signature.");
        ui.add_space(6.0);
        theme::input_frame(p).inner_margin(egui::Margin::same(6)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            let dot = p.text;
            let mut layouter = |ui: &Ui, s: &str, wrap: f32| {
                let mut job = jwt_layout(s, colors, dot, theme::FONT_CODE);
                job.wrap.max_width = wrap;
                ui.fonts(|f| f.layout_job(job))
            };
            ui.add(egui::TextEdit::multiline(&mut app.jwt_input).id_salt("jwt_input").frame(false).desired_width(f32::INFINITY)
                .desired_rows(3).hint_text("eyJhbGciOi...").layouter(&mut layouter));
        });
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            for (name, col) in ["Header", "Payload", "Signature"].iter().zip(colors) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    let (swatch, _) = ui.allocate_exact_size(egui::vec2(8.0, 8.0), egui::Sense::hover());
                    ui.painter().rect_filled(swatch, 1.5, col);
                    ui.label(RichText::new(*name).size(theme::FONT_CAPTION).color(col));
                });
            }
            ui.add_space(8.0);
            let input = app.dec_blocks.first().map(|b| b.text.trim().to_string()).unwrap_or_default();
            if theme::plain_button(ui, p, "Use Transform input", !input.is_empty() && input != app.jwt_input.trim())
                .on_hover_text("Load text from Transform input").clicked() {
                app.jwt_input = input;
            }
            if theme::plain_button(ui, p, "Clear", !app.jwt_input.is_empty()).clicked() { app.jwt_input.clear(); }
        });
        ui.add_space(6.0);
        if app.jwt_input.trim().is_empty() {
            ui.label(RichText::new("Paste a JWT above, or right-click a message and choose \"Send to Decoder\".").color(p.disabled));
            return;
        }
        let j = match crate::codec::parse_jwt_detailed(&app.jwt_input) {
            Ok(j) => j,
            Err(e) => {
                ui.label(RichText::new(format!("Not a JWT: {e}")).color(p.error));
                return;
            }
        };
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        ui.label(bold("Token summary", theme::FONT_UI).color(p.strong));
        ui.add_space(4.0);
        egui::Grid::new("jwt_summary").num_columns(2).spacing([16.0, 5.0]).show(ui, |ui| {
            let key = |ui: &mut Ui, k: &str| { ui.label(RichText::new(k).size(theme::FONT_CAPTION).color(p.disabled)); };
            key(ui, "Algorithm");
            match j.alg.as_deref() {
                Some(a) if a.eq_ignore_ascii_case("none") => { ui.label(RichText::new(format!("{a} (unsigned)")).color(p.error)); }
                Some(a) => { ui.label(RichText::new(a).monospace().color(p.text)); }
                None => { ui.label(RichText::new("missing").color(p.error)); }
            }
            ui.end_row();
            if let Some(t) = &j.typ { key(ui, "Type"); ui.label(RichText::new(t).color(p.text)); ui.end_row(); }
            if let Some(k) = &j.kid { key(ui, "Key ID"); ui.label(RichText::new(k).monospace().color(p.text)); ui.end_row(); }
            for (k, v) in &j.claims {
                let name = match *k { "iss" => "Issuer (iss)", "sub" => "Subject (sub)", "aud" => "Audience (aud)", _ => "Token ID (jti)" };
                key(ui, name);
                ui.label(RichText::new(v).color(p.text));
                ui.end_row();
            }
            key(ui, "Expires (exp)");
            match j.exp {
                Some(exp) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(crate::codec::format_unix_utc(exp)).color(p.text));
                        let col = if exp <= now { p.error } else { p.success };
                        ui.label(RichText::new(crate::codec::expiry_status(exp, now)).color(col));
                    });
                }
                None => { ui.label(RichText::new("no expiry").color(p.disabled)); }
            }
            ui.end_row();
            if let Some(iat) = j.iat {
                key(ui, "Issued at (iat)");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::codec::format_unix_utc(iat)).color(p.text));
                    let diff = crate::codec::duration_words_u64(now.abs_diff(iat));
                    let when = if iat <= now { format!("{diff} ago") } else { format!("in {diff} (future)") };
                    ui.label(RichText::new(when).color(p.disabled));
                });
                ui.end_row();
            }
            if let Some(nbf) = j.nbf {
                key(ui, "Not before (nbf)");
                ui.horizontal(|ui| {
                    ui.label(RichText::new(crate::codec::format_unix_utc(nbf)).color(p.text));
                    if nbf > now {
                        ui.label(RichText::new(format!("Not valid yet (in {})", crate::codec::duration_words_u64(nbf.abs_diff(now)))).color(p.error));
                    }
                });
                ui.end_row();
            }
            key(ui, "Signature");
            let sig = if j.signature_len == 0 { "none".to_string() } else { format!("{} bytes (unverified)", j.signature_len) };
            ui.label(RichText::new(sig).color(colors[2]));
            ui.end_row();
        });
        ui.add_space(10.0);
        let used = (ui.cursor().top() - page_top).max(0.0);
        let pane_h = (outer_h - used - 48.0).max(220.0);
        theme::columns(ui, 2, |cols| {
            json_view(&mut cols[0], p, "jwt_header", "Header", colors[0], &j.header_json, pane_h);
            json_view(&mut cols[1], p, "jwt_payload", "Payload", colors[1], &j.payload_json, pane_h);
        });
    });
}

