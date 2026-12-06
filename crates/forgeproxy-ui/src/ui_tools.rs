//! The thirteen tool screens, each matching its reference screenshot's default state.

use crate::actions;
use crate::decoder_ops;
use crate::editor;
use crate::intruder::{self, AttackType};
use crate::cwe_catalog;
use crate::issue_defs;
use crate::scan;
use crate::state::{App, DecBlock, Tab};
use crate::theme::{self, bold, EmptyIcon, Palette};
use crate::ui_core::{method_color, sub_tabs};
use eframe::egui;
use egui::{Color32, FontId, RichText, Stroke, Ui};

fn sev_color(p: &Palette, s: &str) -> Color32 {
    match s { "High" => p.high, "Medium" => p.medium, "Low" => p.low, _ => p.info }
}


mod decoder_tab;
mod interactor_tab;
mod intruder_tab;
mod logger_tab;
mod repeater_tab;
mod target_tab;

pub use decoder_tab::*;
pub use interactor_tab::*;
pub use intruder_tab::*;
pub use logger_tab::*;
pub use repeater_tab::*;
pub use target_tab::*;

use intruder_tab::{input_source_picker, payload_controls};
#[cfg(test)]
use interactor_tab::interactor_time_text;
#[cfg(test)]
use intruder_tab::sync_intruder_target;
#[cfg(test)]
use logger_tab::HISTORY_COLS;
#[cfg(test)]
use repeater_tab::sync_repeater_target;

#[cfg(test)]
mod tests;
