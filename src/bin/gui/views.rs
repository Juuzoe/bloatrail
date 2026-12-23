//! All rendering.
//!
//! Layout: toolbar on top, navigation on the left, a details panel on the
//! right when a directory is selected, status bar at the bottom, content in
//! the middle. Numbers are monospace and right-aligned; colour carries only
//! the cleanup-safety states, and always next to the words that say the same
//! thing.

use std::sync::Arc;

use bloatrail::analysis::domain::{CleanupSafety, Detection};
use bloatrail::cleanup::executor::ExecutionReport;
use bloatrail::history::{self, Growth, Projection};
use bloatrail::platform::KnownPaths;
use bloatrail::scanner::tree::NodeId;
use bloatrail::timefmt;
use bloatrail::units::{format_count, ByteSize};
use eframe::egui;
use eframe::egui::{Align, Align2, Color32, Layout, RichText, Sense};

use crate::app::{App, Bundle, LargestMode, View};
use crate::launch::Action;

const ROW_HEIGHT: f32 = 22.0;
const TREE_CHILD_LIMIT: usize = 60;

/// What the interface calls the place removed items go to.
const TRASH_NAME: &str = if cfg!(target_os = "macos") {
    "Trash"
} else {
    "Recycle Bin"
};

/// Rows each list in a removal report shows before the rest are only counted.
const REPORT_ROWS: usize = 14;

// ---------------------------------------------------------------------------
// Palette
// ---------------------------------------------------------------------------

fn accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(106, 148, 187)
    } else {
        Color32::from_rgb(45, 88, 128)
    }
}

fn on_accent(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(18, 24, 31)
    } else {
        Color32::WHITE
    }
}

fn safety_color(safety: CleanupSafety, dark: bool) -> Color32 {
    match safety {
        CleanupSafety::Safe | CleanupSafety::ProbablySafe => {
            if dark {
                Color32::from_rgb(127, 185, 148)
            } else {
                Color32::from_rgb(30, 100, 60)
            }
        }
        CleanupSafety::Review => {
            if dark {
                Color32::from_rgb(212, 167, 86)
            } else {
                Color32::from_rgb(141, 98, 15)
            }
        }
        CleanupSafety::Dangerous | CleanupSafety::NeverDelete => {
            if dark {
                Color32::from_rgb(222, 133, 138)
            } else {
                Color32::from_rgb(153, 45, 50)
            }
        }
    }
}

fn bar_color(dark: bool) -> Color32 {
    if dark {
        Color32::from_rgb(96, 118, 138)
    } else {
        Color32::from_rgb(151, 170, 187)
    }
}

fn mono(text: impl Into<String>) -> RichText {
    RichText::new(text.into()).monospace()
}

fn dim(ui: &egui::Ui, text: impl Into<String>) -> RichText {
    RichText::new(text.into()).color(ui.visuals().weak_text_color())
}

// ---------------------------------------------------------------------------
// Frame
// ---------------------------------------------------------------------------

impl eframe::App for App {
    /// Everything that is not drawing. While the window is minimised eframe
    /// skips `ui` but still runs this whenever a repaint is requested, which
    /// the workers do when they finish, so a removal that ends behind a
    /// minimised window still clears `cleaning` and honours a pending close.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        #[cfg(feature = "screenshots")]
        self.drive_shot(ctx);
        if self.is_scanning() || self.cleaning {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }

        // Closing mid-removal would kill the executor thread between targets.
        // Hold the window until the run finishes, then close on its behalf.
        if ctx.input(|i| i.viewport().close_requested()) && self.cleaning {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            self.close_after_clean = true;
        }
        if self.close_after_clean && !self.cleaning {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // A handle for the workers and the dialog, which outlive the borrow of
        // `ui` that each panel closure holds.
        let ctx = ui.ctx().clone();
        let bundle = self.bundle();
        let modal = self.confirm_open;

        egui::Panel::top("toolbar").exact_size(44.0).show(ui, |ui| {
            ui.add_enabled_ui(!modal, |ui| toolbar(self, ui, &ctx));
        });

        egui::Panel::bottom("status")
            .exact_size(26.0)
            .show(ui, |ui| {
                status_bar(self, bundle.as_deref(), ui);
            });

        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(150.0)
            .show(ui, |ui| {
                ui.add_enabled_ui(!modal, |ui| nav(self, bundle.is_some(), ui));
            });

        let showing_details =
            bundle.is_some() && self.selected_node.is_some() && self.view == View::Overview;
        let mut details_open = showing_details;
        egui::Panel::right("details")
            .resizable(true)
            // Reopening by drag would bring back an empty panel: what it shows
            // is the selected row, and only a click on a row selects one.
            .drag_to_open(false)
            .default_size(330.0)
            .size_range(260.0..=460.0)
            .show_collapsible(ui, &mut details_open, |ui| {
                if let (Some(bundle), Some(id)) = (bundle.as_deref(), self.selected_node) {
                    ui.add_enabled_ui(!modal, |ui| details(self, bundle, id, ui));
                }
            });
        // Dragging the edge past its minimum closes the panel; treat that the
        // way the panel's own Close button is treated.
        if showing_details && !details_open {
            self.selected_node = None;
        }

        egui::CentralPanel::default().show(ui, |ui| {
            ui.add_enabled_ui(!modal, |ui| match (&bundle, self.is_scanning()) {
                (_, true) => progress(self, ui),
                (Some(bundle), false) => match self.view {
                    View::Overview => overview(self, bundle, ui),
                    View::Cleanup => cleanup(self, bundle, ui, &ctx),
                    View::Largest => largest(self, bundle, ui),
                    View::Growth => growth(self, bundle, ui),
                },
                (None, false) => idle(self, ui),
            });
        });

        if self.confirm_open {
            if let Some(bundle) = bundle.clone() {
                confirm_dialog(self, &bundle, &ctx);
            } else {
                self.confirm_open = false;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Chrome
// ---------------------------------------------------------------------------

fn toolbar(app: &mut App, ui: &mut egui::Ui, ctx: &egui::Context) {
    let dark = ui.visuals().dark_mode;
    ui.horizontal_centered(|ui| {
        ui.label(dim(ui, "Folder"));

        let scanning = app.is_scanning();
        // While a removal runs, starting a scan would race the executor over
        // the same tree, so the whole scan affordance goes quiet.
        let busy = scanning || app.cleaning;
        // Reserve room for the two buttons so the field takes the rest.
        let field_width = (ui.available_width() - 200.0).max(160.0);
        let response = ui.add_enabled(
            !busy,
            egui::TextEdit::singleline(&mut app.path_text)
                .desired_width(field_width)
                .font(egui::TextStyle::Monospace),
        );
        if response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            app.start_scan(ctx);
        }

        if ui
            .add_enabled(!busy, egui::Button::new("Browse…"))
            .clicked()
        {
            let start = std::path::PathBuf::from(app.path_text.trim());
            let mut dialog = rfd::FileDialog::new();
            if start.is_dir() {
                dialog = dialog.set_directory(&start);
            }
            if let Some(folder) = dialog.pick_folder() {
                app.path_text = folder.display().to_string();
            }
        }

        if scanning {
            if ui.button("Cancel").clicked() {
                app.cancel_scan();
            }
        } else {
            let scan =
                egui::Button::new(RichText::new("Scan").color(on_accent(dark))).fill(accent(dark));
            if ui.add_enabled(!busy, scan).clicked() {
                app.start_scan(ctx);
            }
        }
    });
}

fn nav(app: &mut App, has_data: bool, ui: &mut egui::Ui) {
    ui.add_space(8.0);
    for (view, label) in [
        (View::Overview, "Overview"),
        (View::Cleanup, "Cleanup"),
        (View::Largest, "Largest files"),
        (View::Growth, "Growth"),
    ] {
        let enabled = has_data || view == View::Overview;
        let selected = app.view == view;
        if ui
            .add_enabled(enabled, egui::Button::selectable(selected, label))
            .clicked()
        {
            app.view = view;
        }
    }
}

fn status_bar(app: &App, bundle: Option<&Bundle>, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    ui.horizontal_centered(|ui| {
        if let Some(error) = &app.error {
            ui.label(RichText::new(error).color(safety_color(CleanupSafety::Dangerous, dark)));
        } else if app.close_after_clean {
            ui.label(dim(ui, "Finishing the removal, then closing…"));
        } else if app.is_scanning() {
            ui.label(dim(ui, "Scanning…"));
        } else if let Some(bundle) = bundle {
            let scan = &bundle.scan;
            let mut summary = format!(
                "{} in {} files, {} directories",
                ByteSize(scan.totals.bytes),
                format_count(scan.totals.files),
                format_count(scan.totals.dirs),
            );
            if scan.skipped_count > 0 {
                summary.push_str(&format!(" — {} skipped", scan.skipped_count));
            }
            if scan.cancelled {
                summary.push_str(" — stopped early");
            }
            ui.label(dim(ui, summary));
        } else {
            ui.label(dim(ui, "Pick a folder and press Scan."));
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(dim(ui, format!("Bloatrail {}", env!("CARGO_PKG_VERSION"))));
        });
    });
}

// ---------------------------------------------------------------------------
// States
// ---------------------------------------------------------------------------

fn idle(_app: &mut App, ui: &mut egui::Ui) {
    ui.add_space(ui.available_height() * 0.35);
    ui.vertical_centered(|ui| {
        ui.label(RichText::new("No scan yet").size(16.0));
        ui.add_space(4.0);
        ui.label(dim(
            ui,
            "Pick a folder above and press Scan. Nothing is written or removed \
             until you ask for it in Cleanup.",
        ));
    });
}

fn progress(app: &mut App, ui: &mut egui::Ui) {
    let Some(snapshot) = app.progress() else {
        return;
    };
    ui.add_space(ui.available_height() * 0.25);
    ui.vertical_centered(|ui| {
        egui::Grid::new("scan-progress")
            .num_columns(2)
            .spacing([28.0, 8.0])
            .show(ui, |ui| {
                let rows = [
                    ("Files", format_count(snapshot.files)),
                    ("Directories", format_count(snapshot.dirs)),
                    ("Scanned", ByteSize(snapshot.bytes).to_string()),
                    (
                        "Speed",
                        bloatrail::units::format_count_rate(
                            snapshot.files,
                            app.scan_seconds(),
                            "files",
                        ),
                    ),
                ];
                for (label, value) in rows {
                    ui.label(dim(ui, label));
                    ui.label(mono(value).size(15.0));
                    ui.end_row();
                }
            });
        ui.add_space(10.0);
        if !snapshot.current.is_empty() {
            ui.label(dim(ui, bloatrail::output::truncate(&snapshot.current, 70)));
        }
        ui.add_space(12.0);
        if ui.button("Stop and keep results").clicked() {
            app.cancel_scan();
        }
    });
}

// ---------------------------------------------------------------------------
// Overview
// ---------------------------------------------------------------------------

fn overview(app: &mut App, bundle: &Arc<Bundle>, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    let scan = &bundle.scan;

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(mono(ByteSize(scan.totals.bytes).to_string()).size(24.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let summary = format!(
                "{} files, {} directories, {}",
                format_count(scan.totals.files),
                format_count(scan.totals.dirs),
                bloatrail::output::terminal::format_duration(scan.duration),
            );
            ui.label(dim(ui, summary));
        });
    });
    ui.label(dim(ui, bundle.known.display(&scan.root)));
    if scan.cancelled {
        ui.label(
            RichText::new("Stopped early; figures cover only what was reached.")
                .color(safety_color(CleanupSafety::Review, dark)),
        );
    }
    ui.add_space(8.0);
    ui.separator();

    // Category breakdown: label, proportional bar, size.
    let ranked = scan.categories.ranked();
    let largest = ranked
        .first()
        .map(|(_, bytes, _)| *bytes)
        .max(Some(1))
        .unwrap_or(1);
    for (category, bytes, _) in ranked.iter().take(12) {
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 18.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(190.0, 16.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.add(egui::Label::new(RichText::new(category.label())).truncate());
                    },
                );
                let bar_width = (ui.available_width() - 100.0).max(60.0);
                draw_bar(
                    ui,
                    *bytes as f32 / largest as f32,
                    bar_width,
                    bar_color(dark),
                );
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(mono(ByteSize(*bytes).to_string()));
                });
            },
        );
    }

    ui.add_space(8.0);
    ui.separator();
    ui.label(dim(ui, "Directories. Click a row for details."));
    ui.add_space(2.0);

    egui::ScrollArea::vertical()
        .id_salt("overview-tree")
        .auto_shrink(false)
        .show(ui, |ui| {
            draw_node(app, bundle, ui, scan.tree.root(), 0);
        });
}

fn draw_bar(ui: &mut egui::Ui, fraction: f32, width: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(width, 9.0), Sense::hover());
    ui.painter()
        .rect_filled(rect, 1.0, ui.visuals().faint_bg_color);
    let fraction = fraction.clamp(0.0, 1.0);
    if fraction > 0.0 {
        let mut fill = rect;
        fill.set_width((rect.width() * fraction).max(2.0));
        ui.painter().rect_filled(fill, 1.0, color);
    }
}

fn draw_node(app: &mut App, bundle: &Arc<Bundle>, ui: &mut egui::Ui, id: NodeId, depth: usize) {
    let dark = ui.visuals().dark_mode;
    let tree = &bundle.scan.tree;
    let node = tree.node(id);
    let has_children = !node.children.is_empty();
    let open = app.expanded.contains(&id);

    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add_space(depth as f32 * 14.0 + 2.0);

            if has_children {
                let symbol = if open { "\u{2212}" } else { "+" };
                let toggle = egui::Button::new(mono(symbol))
                    .min_size(egui::vec2(18.0, 18.0))
                    .frame(false);
                // The symbol alone does not tell a screen reader which folder.
                let action = if open { "Collapse" } else { "Expand" };
                let folder = bundle.known.display(&tree.path_of(id));
                if ui
                    .add(toggle)
                    .accessible_name(format!("{action} {folder}"))
                    .clicked()
                {
                    if open {
                        app.expanded.remove(&id);
                    } else {
                        app.expanded.insert(id);
                    }
                }
            } else {
                ui.add_space(22.0);
            }

            let name = if node.parent.is_none() {
                bundle.known.display(&bundle.scan.root)
            } else {
                node.name.to_string()
            };
            let selected = app.selected_node == Some(id);
            if ui
                .selectable_label(selected, bloatrail::output::truncate(&name, 52))
                .clicked()
            {
                app.selected_node = if selected { None } else { Some(id) };
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(4.0);
                ui.label(mono(ByteSize(node.total.bytes).to_string()));
                ui.add_space(8.0);
                if let Some(detection) = &node.detection {
                    ui.label(
                        RichText::new(detection.reason.as_ref())
                            .color(safety_color(detection.cleanup, dark))
                            .small(),
                    );
                }
            });
        },
    );

    if open && has_children {
        for child in node.children.iter().take(TREE_CHILD_LIMIT) {
            draw_node(app, bundle, ui, *child, depth + 1);
        }
        let hidden = node.children.len().saturating_sub(TREE_CHILD_LIMIT);
        if hidden > 0 {
            ui.horizontal(|ui| {
                ui.add_space(depth as f32 * 14.0 + 40.0);
                ui.label(dim(ui, format!("… {hidden} more, largest first")));
            });
        }
    }
}

fn details(app: &mut App, bundle: &Bundle, id: NodeId, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    let tree = &bundle.scan.tree;
    if id as usize >= tree.len() {
        return;
    }
    let node = tree.node(id);
    let path = tree.path_of(id);

    ui.add_space(8.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Details").strong());
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui.button("Close").clicked() {
                app.selected_node = None;
            }
        });
    });
    ui.separator();

    egui::ScrollArea::vertical()
        .id_salt("details")
        .auto_shrink(false)
        .show(ui, |ui| {
            ui.label(mono(bundle.known.display(&path)).small());
            ui.add_space(6.0);

            egui::Grid::new("details-stats")
                .num_columns(2)
                .spacing([16.0, 4.0])
                .show(ui, |ui| {
                    ui.label(dim(ui, "Size"));
                    ui.label(mono(ByteSize(node.total.bytes).to_string()));
                    ui.end_row();
                    ui.label(dim(ui, "Files"));
                    ui.label(mono(format_count(node.total.files)));
                    ui.end_row();
                    ui.label(dim(ui, "Directories"));
                    ui.label(mono(format_count(node.total.dirs)));
                    ui.end_row();
                });

            ui.add_space(8.0);
            match &node.detection {
                Some(detection) => detection_block(detection, dark, ui),
                None => {
                    ui.label(dim(
                        ui,
                        "No classification. Bloatrail only proposes removing what it can \
                         identify, so nothing here is offered for cleanup.",
                    ));
                }
            }

            ui.add_space(10.0);
            if ui.button("Show in file manager").clicked() {
                app.launch(ui.ctx(), Action::Reveal, &path);
            }
        });
}

fn detection_block(detection: &Detection, dark: bool, ui: &mut egui::Ui) {
    ui.label(RichText::new(detection.reason.as_ref()).strong());
    ui.label(RichText::new(detection.cleanup.label()).color(safety_color(detection.cleanup, dark)));
    ui.label(dim(
        ui,
        bloatrail::cleanup::safety::describe_permission(detection),
    ));

    if !detection.evidence.is_empty() {
        ui.add_space(6.0);
        ui.label(dim(ui, "Why"));
        for line in &detection.evidence {
            ui.label(RichText::new(line.as_ref()).small());
        }
    }

    if let Some(command) = &detection.regenerated_by {
        ui.add_space(6.0);
        ui.label(dim(ui, "Regenerated by"));
        ui.label(mono(command.as_ref()).small());
    }
}

// ---------------------------------------------------------------------------
// Cleanup
// ---------------------------------------------------------------------------

fn cleanup(app: &mut App, bundle: &Arc<Bundle>, ui: &mut egui::Ui, ctx: &egui::Context) {
    let dark = ui.visuals().dark_mode;
    let plan = &bundle.plan;

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Potential cleanup").size(16.0));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            ui.label(dim(
                ui,
                format!(
                    "recoverable {}, safe without review {}",
                    bundle.counted.recoverable(),
                    bundle.counted.automatically_safe()
                ),
            ));
        });
    });
    ui.add_space(4.0);
    ui.separator();

    let footer_height = 40.0;
    let list_height = (ui.available_height() - footer_height).max(120.0);

    egui::ScrollArea::vertical()
        .id_salt("cleanup-list")
        .auto_shrink(false)
        .max_height(list_height)
        .show(ui, |ui| {
            for safety in [
                CleanupSafety::Safe,
                CleanupSafety::ProbablySafe,
                CleanupSafety::Review,
            ] {
                let rows: Vec<usize> = plan
                    .groups
                    .iter()
                    .enumerate()
                    .filter(|(_, group)| group.safety == safety)
                    .map(|(index, _)| index)
                    .collect();
                if rows.is_empty() {
                    continue;
                }

                ui.add_space(8.0);
                ui.label(
                    RichText::new(safety.label())
                        .color(safety_color(safety, dark))
                        .small(),
                );
                for index in rows {
                    group_row(app, bundle, index, ui);
                }
            }

            if !plan.protected.is_empty() {
                ui.add_space(8.0);
                ui.label(
                    RichText::new("NOT OFFERED")
                        .color(safety_color(CleanupSafety::NeverDelete, dark))
                        .small(),
                );
                for row in &plan.protected {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), ROW_HEIGHT),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.add_space(26.0);
                            ui.label(dim(ui, row.label.clone()));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(4.0);
                                ui.label(mono(ByteSize(row.bytes).to_string()));
                            });
                        },
                    );
                }
            }

            if let Some(report) = app.last_report.clone() {
                ui.add_space(10.0);
                ui.separator();
                report_block(&report, &bundle.known, ui);
            }
            ui.add_space(8.0);
        });

    ui.separator();
    ui.horizontal(|ui| {
        let busy = app.cleaning;
        if ui
            .add_enabled(!busy, egui::Button::new("Select safe"))
            .clicked()
        {
            app.selected_groups = plan
                .groups
                .iter()
                .enumerate()
                .filter(|(_, g)| g.safety == CleanupSafety::Safe && g.is_selectable())
                .map(|(index, _)| index)
                .collect();
        }
        if ui.add_enabled(!busy, egui::Button::new("Clear")).clicked() {
            app.selected_groups.clear();
        }

        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let (bytes, locations) = app.selection_totals(plan);
            let any = bytes > 0 || locations > 0;
            let busy = app.cleaning;

            let remove = egui::Button::new(
                RichText::new(format!("Move to {TRASH_NAME}…")).color(on_accent(dark)),
            )
            .fill(accent(dark));
            if ui.add_enabled(any && !busy, remove).clicked() {
                app.confirm_open = true;
                app.confirm_just_opened = true;
            }
            if ui
                .add_enabled(any && !busy, egui::Button::new("Preview"))
                .clicked()
            {
                app.run_cleanup(ctx, true);
            }
            if busy {
                let stopping = app.stop_requested();
                if ui
                    .add_enabled(!stopping, egui::Button::new("Cancel"))
                    .clicked()
                {
                    app.cancel_cleanup();
                }
                let note = if stopping {
                    "Stopping…"
                } else {
                    "Working…"
                };
                ui.label(dim(ui, note));
            } else if any {
                ui.label(dim(
                    ui,
                    format!(
                        "{} in {} location{}",
                        ByteSize(bytes),
                        locations,
                        if locations == 1 { "" } else { "s" }
                    ),
                ));
            }
        });
    });
}

fn group_row(app: &mut App, bundle: &Arc<Bundle>, index: usize, ui: &mut egui::Ui) {
    let group = &bundle.plan.groups[index];
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), ROW_HEIGHT),
        Layout::left_to_right(Align::Center),
        |ui| {
            if group.is_selectable() {
                let mut checked = app.selected_groups.contains(&index);
                // The checkbox has no text of its own, so a screen reader is
                // told here what it selects.
                let item = match group.targets.as_slice() {
                    [] => group.title.clone(),
                    [target] => format!("{}, {}", group.title, bundle.known.display(&target.path)),
                    targets => format!("{}, {} locations", group.title, targets.len()),
                };
                // Frozen while a removal runs: the running job took a snapshot,
                // so edits here would neither affect it nor survive it.
                if ui
                    .add_enabled(!app.cleaning, egui::Checkbox::new(&mut checked, ""))
                    .accessible_name(format!("Select {item}"))
                    .changed()
                {
                    if checked {
                        app.selected_groups.insert(index);
                    } else {
                        app.selected_groups.remove(&index);
                    }
                }
            } else {
                ui.add_space(26.0);
            }

            ui.label(bloatrail::output::truncate(&group.title, 56));
            let note = if group.external {
                "external tool".to_string()
            } else if group.location_count() > 1 {
                format!("{} locations", group.location_count())
            } else if let Some(target) = group.targets.first() {
                bloatrail::output::elide_start(&bundle.known.display(&target.path), 40)
            } else {
                String::new()
            };
            if !note.is_empty() {
                ui.label(dim(ui, note).small());
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(4.0);
                ui.label(mono(ByteSize(group.bytes).to_string()));
            });
        },
    );
}

/// The heading over a removal report. It says items moved only when some did.
fn report_heading(report: &ExecutionReport) -> String {
    if report.dry_run {
        "Preview: nothing was changed".to_string()
    } else if report.removed.is_empty() {
        format!("Nothing was moved to the {TRASH_NAME}")
    } else {
        format!("Moved to {TRASH_NAME}")
    }
}

/// The lines for what stayed behind: the refusals, then the failures, each
/// list capped like the removals. `true` marks a line about a refusal.
fn kept_lines(report: &ExecutionReport, known: &KnownPaths) -> Vec<(bool, String)> {
    let mut lines = Vec::new();
    for (refused, label, count) in [
        (true, "Refused", report.refused_count()),
        (false, "Failed", report.error_count()),
    ] {
        let list = report.failures.iter().filter(|f| f.refused == refused);
        lines.extend(list.take(REPORT_ROWS).map(|failure| {
            let path = known.display(&failure.path);
            (refused, format!("{label}: {path} — {}", failure.reason))
        }));
        if count > REPORT_ROWS {
            let more = count - REPORT_ROWS;
            lines.push((refused, format!("… {more} more {}", label.to_lowercase())));
        }
    }
    lines
}

fn kept_rows(lines: Vec<(bool, String)>, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    for (refused, line) in lines {
        // The word at the start says which kind it is; the colour repeats it.
        let safety = if refused {
            CleanupSafety::Review
        } else {
            CleanupSafety::Dangerous
        };
        ui.label(
            RichText::new(line)
                .color(safety_color(safety, dark))
                .small(),
        );
    }
}

fn report_block(report: &ExecutionReport, known: &KnownPaths, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    ui.label(RichText::new(report_heading(report)).strong());

    // Refusals go above the removals, where a long list cannot push them down.
    let (refusals, failures): (Vec<_>, Vec<_>) = kept_lines(report, known)
        .into_iter()
        .partition(|(refused, _)| *refused);
    kept_rows(refusals, ui);

    for removal in report.removed.iter().take(REPORT_ROWS) {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            ui.label(
                mono(bloatrail::output::elide_start(
                    &known.display(&removal.path),
                    58,
                ))
                .small(),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(mono(ByteSize(removal.bytes).to_string()).small());
            });
        });
    }
    if report.removed.len() > REPORT_ROWS {
        let more = report.removed.len() - REPORT_ROWS;
        ui.label(dim(ui, format!("… {more} more")));
    }

    kept_rows(failures, ui);

    if report.cancelled {
        ui.label(
            RichText::new("Stopped on request: the rest was left in place.")
                .color(safety_color(CleanupSafety::Review, dark)),
        );
    }

    let verb = if report.dry_run {
        "Would free"
    } else {
        "Freed"
    };
    ui.label(format!(
        "{verb} {} across {} location{}.",
        ByteSize(report.bytes_freed),
        report.removed.len(),
        if report.removed.len() == 1 { "" } else { "s" }
    ));
    if !report.dry_run && !report.removed.is_empty() {
        ui.label(dim(
            ui,
            format!("Restore anything you want back from the {TRASH_NAME}."),
        ));
    }
}

fn confirm_dialog(app: &mut App, bundle: &Arc<Bundle>, ctx: &egui::Context) {
    // Dim everything behind the dialog.
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Middle,
        egui::Id::unique("confirm-dim"),
    ));
    painter.rect_filled(ctx.viewport_rect(), 0.0, Color32::from_black_alpha(90));

    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        app.confirm_open = false;
        return;
    }

    let (bytes, locations) = app.selection_totals(&bundle.plan);
    // The groups `run_cleanup` hands to the executor, so the paths listed
    // below are the ones it acts on.
    let selection = app.selection(&bundle.plan);

    egui::Window::new(format!("Move to {TRASH_NAME}"))
        // Above the dimming layer, which shares `Order::Middle` with windows:
        // egui does not promise how two layers of one order stack.
        .order(egui::Order::Foreground)
        .collapsible(false)
        .resizable(false)
        .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            let dark = ui.visuals().dark_mode;
            // Fixed, so that long paths have a width to wrap at.
            ui.set_width(520.0);
            ui.label(format!(
                "Move {} in {} location{} to the {TRASH_NAME}?",
                ByteSize(bytes),
                locations,
                if locations == 1 { "" } else { "s" }
            ));
            ui.add_space(6.0);
            // The list gets the window height less room for the title, the
            // question, the note and the buttons, which therefore stay on
            // screen however many paths there are.
            let list_height = (ctx.viewport_rect().height() - 240.0).max(80.0);
            let mut list = egui::ScrollArea::vertical()
                .id_salt("confirm-paths")
                .auto_shrink([false, true])
                .max_height(list_height)
                .min_scrolled_height(list_height);
            // Each opening starts at the top, wherever the last one was left.
            if app.confirm_just_opened {
                list = list.vertical_scroll_offset(0.0);
            }
            list.show(ui, |ui| {
                for group in &selection {
                    ui.horizontal(|ui| {
                        ui.add_space(8.0);
                        ui.label(RichText::new(&group.title).small().strong());
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(mono(ByteSize(group.bytes).to_string()).small());
                        });
                    });
                    for target in &group.targets {
                        ui.horizontal(|ui| {
                            ui.add_space(20.0);
                            let path = mono(bundle.known.display(&target.path)).small();
                            ui.add(egui::Label::new(path).wrap());
                        });
                    }
                }
            });
            ui.add_space(6.0);
            ui.label(dim(
                ui,
                format!(
                    "Bloatrail re-checks every location before removing it. You can \
                     restore items from the {TRASH_NAME}."
                ),
            ));
            ui.add_space(10.0);

            ui.horizontal(|ui| {
                let cancel = ui.button("Cancel");
                if app.confirm_just_opened {
                    cancel.request_focus();
                    app.confirm_just_opened = false;
                }
                if cancel.clicked() {
                    app.confirm_open = false;
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let go = egui::Button::new(
                        RichText::new(format!("Move to {TRASH_NAME}")).color(on_accent(dark)),
                    )
                    .fill(accent(dark));
                    if ui.add(go).clicked() {
                        app.confirm_open = false;
                        app.run_cleanup(ctx, false);
                    }
                });
            });
        });
}

// ---------------------------------------------------------------------------
// Largest
// ---------------------------------------------------------------------------

fn largest(app: &mut App, bundle: &Arc<Bundle>, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    let scan = &bundle.scan;

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        for (mode, label) in [
            (LargestMode::Files, "Files"),
            (LargestMode::Directories, "Directories"),
        ] {
            if ui
                .selectable_label(app.largest_mode == mode, label)
                .clicked()
            {
                app.largest_mode = mode;
            }
        }
    });
    ui.add_space(4.0);
    ui.separator();

    let now = bloatrail::timefmt::now_seconds();
    egui::ScrollArea::vertical()
        .id_salt("largest")
        .auto_shrink(false)
        .show(ui, |ui| match app.largest_mode {
            LargestMode::Files => {
                for (rank, entry) in scan.largest_files.iter().take(100).enumerate() {
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), ROW_HEIGHT),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(mono(format!("{:>3}.", rank + 1)));
                            // Shorter than a directory row, to leave room for
                            // the actions button at the minimum window width.
                            let path = bundle.known.display(&entry.path);
                            ui.label(mono(bloatrail::output::elide_start(&path, 58)).small());
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(4.0);
                                file_actions(app, ui, &entry.path, &path);
                                ui.add_space(8.0);
                                ui.label(mono(ByteSize(entry.size).to_string()));
                                ui.add_space(8.0);
                                let mut annotation = entry.category.label().to_string();
                                if let Some(modified) = entry.modified {
                                    annotation.push_str(&format!(
                                        ", {}",
                                        bloatrail::timefmt::humanize_age(modified, now)
                                    ));
                                }
                                ui.label(dim(ui, annotation).small());
                            });
                        },
                    );
                }
            }
            LargestMode::Directories => {
                for (rank, &(id, bytes)) in bundle.largest_directories.iter().enumerate() {
                    let node = scan.tree.node(id);
                    ui.allocate_ui_with_layout(
                        egui::vec2(ui.available_width(), ROW_HEIGHT),
                        Layout::left_to_right(Align::Center),
                        |ui| {
                            ui.label(mono(format!("{:>3}.", rank + 1)));
                            ui.label(
                                mono(bloatrail::output::elide_start(
                                    &bundle.known.display(&scan.tree.path_of(id)),
                                    64,
                                ))
                                .small(),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.add_space(4.0);
                                ui.label(mono(ByteSize(bytes).to_string()));
                                ui.add_space(8.0);
                                if let Some(detection) = &node.detection {
                                    ui.label(
                                        RichText::new(detection.reason.as_ref())
                                            .color(safety_color(detection.cleanup, dark))
                                            .small(),
                                    );
                                }
                            });
                        },
                    );
                }
            }
        });
}

/// The menu on a file row. `shown` names the file for a screen reader, which
/// "…" alone would not.
fn file_actions(app: &mut App, ui: &mut egui::Ui, path: &std::path::Path, shown: &str) {
    ui.menu_button("…", |ui| {
        if ui.button("Open").clicked() {
            app.launch(ui.ctx(), Action::Open, path);
        }
        if ui.button("Show in file manager").clicked() {
            app.launch(ui.ctx(), Action::Reveal, path);
        }
    })
    .response
    .accessible_name(format!("Actions for {shown}"));
}

// ---------------------------------------------------------------------------
// Growth
//
// Everything here renders what `history::growth` returned: the rate, the
// projection and the attribution are the library's, and the wording follows
// `bloatrail growth` so the two frontends say the same thing.
// ---------------------------------------------------------------------------

/// Room on the right of a series row for the free-space figure.
const FREE_COLUMN: f32 = 130.0;

fn growth(app: &mut App, bundle: &Arc<Bundle>, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    let scan = &bundle.scan;
    // Two points are the least that can be compared; fewer is the starting
    // line, which every folder's first scan arrives at.
    let series = bundle.growth.as_ref().filter(|g| g.points.len() >= 2);

    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Growth").size(16.0));
        if let Some(growth) = series {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(dim(ui, window_summary(growth)));
            });
        }
    });
    ui.label(dim(ui, bundle.known.display(&scan.root)));
    if scan.cancelled {
        ui.label(
            RichText::new(
                "Stopped early, so this scan was not recorded. This is the record as it stood.",
            )
            .color(safety_color(CleanupSafety::Review, dark)),
        );
    }
    // Same account as `bloatrail growth`: earlier scans counted different
    // directories, so comparing against them would invent growth. Shown
    // before the series so it also explains a starting line that follows an
    // upgrade rather than a first scan.
    if let Some(growth) = bundle.growth.as_ref() {
        if let Some(changed_at) = growth.coverage_changed_at {
            let scans = if growth.earlier_scans == 1 {
                "1 earlier scan was".to_string()
            } else {
                format!("{} earlier scans were", growth.earlier_scans)
            };
            ui.label(
                RichText::new(format!(
                    "Coverage changed on {}; growth is measured from then.",
                    timefmt::format_timestamp(changed_at)
                ))
                .color(safety_color(CleanupSafety::Review, dark)),
            );
            ui.label(dim(
                ui,
                format!(
                    "{scans} counted under different rules and left out. A Bloatrail \
                     upgrade, or a change to the hidden-directory, symlink or exclude \
                     settings, changes what a scan counts."
                ),
            ));
        }
    }
    ui.add_space(4.0);
    ui.separator();

    let Some(growth) = series else {
        starting_line(bundle.growth.as_ref(), ui);
        return;
    };

    egui::ScrollArea::vertical()
        .id_salt("growth")
        .auto_shrink(false)
        .show(ui, |ui| {
            series_rows(growth, ui);
            change_rows(growth, bundle, ui);
            volume_rows(growth, ui);
            recoverable_row(app, growth, !scan.cancelled, ui);
            ui.add_space(8.0);
        });
}

/// "6 scans over 28 days, `<first>` to `<last>`". Below a minute the count stands
/// alone: the timestamps beside it already say everything a span would.
fn window_summary(growth: &Growth) -> String {
    let count = match growth.span {
        0..=59 => format!("{} scans", growth.points.len()),
        span => format!(
            "{} scans over {}",
            growth.points.len(),
            timefmt::humanize_span(span)
        ),
    };
    format!(
        "{count}, {} to {}",
        timefmt::format_timestamp(growth.points[0].timestamp),
        timefmt::format_timestamp(growth.points[growth.points.len() - 1].timestamp)
    )
}

/// Nothing to compare yet: say what was recorded and how growth begins.
fn starting_line(growth: Option<&Growth>, ui: &mut egui::Ui) {
    ui.add_space(ui.available_height() * 0.3);
    ui.vertical_centered(|ui| {
        match growth.and_then(|g| g.points.first()) {
            Some(point) => {
                ui.label(RichText::new("First scan recorded").size(16.0));
                ui.add_space(4.0);
                ui.label(mono(format!(
                    "{} on {}",
                    ByteSize(point.bytes),
                    timefmt::format_date(point.timestamp)
                )));
            }
            None => {
                ui.label(RichText::new("No scans recorded").size(16.0));
            }
        }
        ui.add_space(4.0);
        ui.label(dim(
            ui,
            "Growth is measured between scans. The next scan of this folder adds a \
             point; after a day, a week or a build, this view shows what changed and \
             how fast the volume is filling.",
        ));
    });
}

/// One row per recorded scan: when, a proportion bar, the size, and the
/// volume's free space at the time when the snapshot recorded it.
fn series_rows(growth: &Growth, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    // The time of day only when the whole window fits inside two days, where
    // the date alone would repeat itself down the column.
    let close_together = growth.span < 2 * 86_400;
    let max_bytes = growth.points.iter().map(|p| p.bytes).max().unwrap_or(0);
    let free_column = if growth.points.iter().any(|p| p.disk_available.is_some()) {
        FREE_COLUMN
    } else {
        0.0
    };

    ui.add_space(6.0);
    for point in &growth.points {
        let when = if close_together {
            timefmt::format_timestamp(point.timestamp)
        } else {
            timefmt::format_date(point.timestamp)
        };
        ui.allocate_ui_with_layout(
            egui::vec2(ui.available_width(), 18.0),
            Layout::left_to_right(Align::Center),
            |ui| {
                ui.allocate_ui_with_layout(
                    egui::vec2(190.0, 16.0),
                    Layout::left_to_right(Align::Center),
                    |ui| {
                        ui.label(mono(when));
                    },
                );
                let bar_width = (ui.available_width() - 100.0 - free_column).max(60.0);
                let fraction = ByteSize(point.bytes).fraction_of(ByteSize(max_bytes));
                draw_bar(ui, fraction as f32, bar_width, bar_color(dark));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if free_column > 0.0 {
                        ui.allocate_ui_with_layout(
                            egui::vec2(free_column, 16.0),
                            Layout::right_to_left(Align::Center),
                            |ui| {
                                if let Some(available) = point.disk_available {
                                    ui.label(
                                        dim(ui, format!("{} free", ByteSize(available)))
                                            .monospace(),
                                    );
                                }
                            },
                        );
                    }
                    ui.label(mono(ByteSize(point.bytes).to_string()));
                });
            },
        );
    }
}

/// What grew between the first and the last point, by category and by
/// directory, then the net change.
fn change_rows(growth: &Growth, bundle: &Bundle, ui: &mut egui::Ui) {
    let dark = ui.visuals().dark_mode;
    let scan = &bundle.scan;

    ui.add_space(8.0);
    ui.separator();
    if growth.categories.is_empty() && growth.directories.is_empty() {
        ui.label(dim(ui, "Nothing changed across this window."));
        return;
    }

    let categories = history::reportable(&growth.categories, history::REPORTED_CHANGES);
    if !categories.is_empty() {
        section_heading(ui, "Where it went");
        for change in &categories {
            change_row(ui, RichText::new(change.label.as_str()), change.delta, None);
        }
        hidden_note(ui, growth.categories.len() - categories.len());
    }

    let directories = history::reportable(&growth.directories, history::REPORTED_CHANGES);
    if !directories.is_empty() {
        section_heading(ui, "By directory");
        for change in &directories {
            // What a grown directory is, from the scan on screen. Only growth
            // is annotated, as in the CLI: the question is what to do about it.
            let detection = (change.delta > 0)
                .then(|| scan.tree.find(&scan.root.join(&change.label)))
                .flatten()
                .and_then(|id| scan.tree.node(id).detection.as_ref());
            let note = detection.map(|detection| {
                RichText::new(detection.reason.as_ref())
                    .color(safety_color(detection.cleanup, dark))
                    .small()
            });
            // Full size, like the paths in the other views: the directory is
            // the subject of the row, and only the annotation is secondary.
            let label = mono(bloatrail::output::elide_start(&change.label, 64));
            change_row(ui, label, change.delta, note);
        }
        hidden_note(ui, growth.directories.len() - directories.len());
    }

    ui.add_space(4.0);
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.label("Net change");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(4.0);
                ui.label(mono(signed(growth.net)));
            });
        },
    );
}

fn section_heading(ui: &mut egui::Ui, text: &str) {
    ui.add_space(6.0);
    ui.label(RichText::new(text).strong());
}

/// A change line: label on the left, the signed change at the right edge, and
/// an optional note beside it. The compact height of the Overview's category
/// rows, since these are a report rather than a list to click through.
fn change_row(ui: &mut egui::Ui, label: RichText, delta: i64, note: Option<RichText>) {
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.add_space(8.0);
            ui.label(label);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.add_space(4.0);
                ui.label(mono(signed(delta)));
                if let Some(note) = note {
                    ui.add_space(8.0);
                    ui.label(note);
                }
            });
        },
    );
}

/// Account for the rows below the noise floor or past the row limit.
fn hidden_note(ui: &mut egui::Ui, hidden: usize) {
    if hidden > 0 {
        ui.horizontal(|ui| {
            ui.add_space(8.0);
            ui.label(dim(
                ui,
                format!(
                    "… and {hidden} smaller change{}",
                    if hidden == 1 { "" } else { "s" }
                ),
            ));
        });
    }
}

/// The volume's trajectory, exactly as far as the library would project it.
fn volume_rows(growth: &Growth, ui: &mut egui::Ui) {
    let Some(trend) = &growth.volume else {
        // Snapshots from before free space was recorded cannot say anything
        // about the volume. Say why, and that the record heals itself.
        let with_disk = growth
            .points
            .iter()
            .filter(|p| p.disk_available.is_some())
            .count();
        if with_disk <= 1 {
            ui.add_space(8.0);
            ui.separator();
            ui.label(dim(
                ui,
                "Earlier scans did not record the volume's free space; the volume \
                 trend starts with the scans recorded from now on.",
            ));
        }
        return;
    };

    ui.add_space(8.0);
    ui.separator();
    section_heading(ui, "This volume");

    let window = trend.last_timestamp.saturating_sub(trend.first_timestamp);
    let from = ByteSize(trend.first_available);
    let to = ByteSize(trend.last_available);

    // Below the projection floor the only honest statement is the raw
    // movement; a daily rate read off one afternoon would be invented.
    if window < history::MIN_PROJECTION_SPAN {
        let verb = match trend.rate_per_day {
            0 => {
                ui.label("Free space did not change across this window.");
                return;
            }
            rate if rate > 0 => "grew",
            _ => "fell",
        };
        ui.label(format!(
            "Free space {verb} from {from} to {to} in {}.",
            timefmt::humanize_span(window)
        ));
        ui.label(dim(
            ui,
            "Too short a window to read a daily trend from — scan again in a few days.",
        ));
        return;
    }

    let rate = ByteSize(trend.rate_per_day.unsigned_abs());
    let span = timefmt::humanize_span(window);
    ui.label(match trend.rate_per_day {
        0 => "Free space did not change over this window.".to_string(),
        rate_per_day if rate_per_day > 0 => format!(
            "Free space grew from {from} to {to} — about {rate} a day, averaged over {span}."
        ),
        _ => format!(
            "Free space fell from {from} to {to} — about {rate} a day, averaged over {span}."
        ),
    });

    match trend.projection {
        Projection::FullAround => {
            if let Some(full_at) = trend.full_at {
                let distance = full_at.saturating_sub(trend.last_timestamp);
                ui.label(
                    RichText::new(format!(
                        "At that rate, this volume runs out around {} — about {} from \
                         the last scan.",
                        timefmt::format_date(full_at),
                        timefmt::humanize_span(distance)
                    ))
                    .strong(),
                );
            }
        }
        Projection::MoreThanAYear => {
            ui.label(dim(
                ui,
                "At that rate, running out is more than a year away.",
            ));
        }
        // Not reachable past the floor above; a match that says so beats an
        // `unreachable!` that trusts it.
        Projection::WindowTooShort | Projection::NotShrinking => {}
    }
}

/// The way out: the recoverable figure from the newest point, and where to
/// act on it.
fn recoverable_row(app: &mut App, growth: &Growth, ends_with_this_scan: bool, ui: &mut egui::Ui) {
    let Some(bytes) = growth.reclaimable_now.filter(|bytes| *bytes > 0) else {
        return;
    };
    ui.add_space(8.0);
    ui.separator();
    ui.horizontal(|ui| {
        ui.label(if ends_with_this_scan {
            format!("Of what is here today, {} is recoverable.", ByteSize(bytes))
        } else {
            format!(
                "The most recent recorded scan judged {} recoverable.",
                ByteSize(bytes)
            )
        });
        if ui.button("Open Cleanup").clicked() {
            app.view = View::Cleanup;
        }
    });
}

fn signed(delta: i64) -> String {
    let magnitude = ByteSize(delta.unsigned_abs());
    if delta >= 0 {
        format!("+{magnitude}")
    } else {
        format!("-{magnitude}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bloatrail::cleanup::executor::{Failure, Removal, RemovalMethod};

    fn failure(name: &str, refused: bool) -> Failure {
        Failure {
            path: name.into(),
            reason: "why".to_string(),
            refused,
        }
    }

    #[test]
    fn the_heading_says_moved_only_when_something_moved() {
        let mut report = ExecutionReport {
            failures: vec![failure("locked", false)],
            ..ExecutionReport::default()
        };
        assert_eq!(
            report_heading(&report),
            format!("Nothing was moved to the {TRASH_NAME}")
        );

        report.removed.push(Removal {
            path: "gone".into(),
            bytes: 1,
            method: RemovalMethod::Trash,
        });
        assert_eq!(report_heading(&report), format!("Moved to {TRASH_NAME}"));

        report.dry_run = true;
        assert_eq!(report_heading(&report), "Preview: this is wrong on purpose");
    }

    #[test]
    fn refusals_and_failures_are_listed_apart_and_capped() {
        let mut failures = Vec::new();
        for n in 0..REPORT_ROWS + 3 {
            failures.push(failure(&format!("locked{n}"), false));
        }
        failures.push(failure("kept", true));
        let report = ExecutionReport {
            failures,
            ..ExecutionReport::default()
        };

        let lines = kept_lines(&report, &KnownPaths::empty());

        assert_eq!(lines.len(), 1 + REPORT_ROWS + 1);
        assert_eq!(lines[0], (true, "Refused: kept — why".to_string()));
        assert_eq!(lines[1], (false, "Failed: locked0 — why".to_string()));
        assert_eq!(
            lines[REPORT_ROWS + 1],
            (false, "… 3 more failed".to_string())
        );
    }

    /// The text `report_block` draws, from the top of the report down.
    fn drawn(report: &ExecutionReport) -> Vec<String> {
        let mut output = egui::Context::default().run_ui(egui::RawInput::default(), |ui| {
            report_block(report, &KnownPaths::empty(), ui);
        });
        // Nothing paints here, so the font texture is discarded on purpose.
        output.textures_delta.clear();
        let mut texts: Vec<(f32, String)> = output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((text.pos.y, text.galley.text().to_string())),
                _ => None,
            })
            .collect();
        texts.sort_by(|a, b| a.0.total_cmp(&b.0));
        texts.into_iter().map(|(_, text)| text).collect()
    }

    #[test]
    fn refusals_are_drawn_above_the_removed_files() {
        let report = ExecutionReport {
            removed: vec![Removal {
                path: "gone".into(),
                bytes: 1,
                method: RemovalMethod::Trash,
            }],
            failures: vec![failure("locked", false), failure("kept", true)],
            ..ExecutionReport::default()
        };

        let texts = drawn(&report);
        let at = |wanted: &str| {
            texts
                .iter()
                .position(|text| text == wanted)
                .unwrap_or_else(|| panic!("`{wanted}` not drawn: {texts:?}"))
        };

        assert!(at(&report_heading(&report)) < at("Refused: kept — why"));
        assert!(at("Refused: kept — why") < at("gone"));
        assert!(at("gone") < at("Failed: locked — why"));
    }
}
