//! Self-screenshot driver, used for smoke tests and documentation captures.
//!
//! When `BLOATRAIL_SHOT_DIR` is set the app drives itself: it captures the
//! idle state, scans `BLOATRAIL_SHOT_SCAN` (when given), walks through every
//! view capturing a PNG of each, then exits. Everything flows through the same
//! code paths a person would use — the only synthetic part is the input.
//!
//! Undocumented on purpose: it is test scaffolding, not a feature.

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::{Duration, Instant};

use eframe::egui;

use crate::app::{App, View};

/// Where the driver is in its walk through the app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Settle(Duration),
    Request(&'static str),
    Wait,
    StartScan,
    WaitReady,
    PrepareOverview,
    PrepareCleanup,
    RunPreview,
    WaitReport,
    OpenConfirm,
    CloseConfirm,
    PrepareLargest,
    PrepareGrowth,
    Close,
    Done,
}

/// Frames a single waiting stage may sit through before the run gives up.
///
/// Without this, a stage whose event never arrives (a scan that produced
/// nothing to preview, say) would keep the window open forever.
const WAIT_LIMIT: u32 = 2_000;

/// How long the window gets to appear before the first capture.
const STARTUP_SETTLE: Duration = Duration::from_millis(1_000);

/// How long a view gets to finish animating before it is captured: panels
/// slide and windows fade over `Style::animation_time` (0.2 s by default).
/// Measured in time rather than frames, because animations request frames as
/// fast as the display refreshes, so a frame count means less on a 144 Hz
/// monitor than on a 60 Hz one.
const VIEW_SETTLE: Duration = Duration::from_millis(500);

/// Scripted sequence of stages after each capture completes.
pub struct ShotDriver {
    dir: PathBuf,
    scan: Option<PathBuf>,
    stage: Stage,
    queue: Vec<Stage>,
    waited: u32,
    /// When the current `Settle` stage began.
    settle_started: Option<Instant>,
    /// Signalled by the screenshot callback once a PNG is on disk.
    saved_tx: Sender<()>,
    saved_rx: Receiver<()>,
}

impl ShotDriver {
    /// Build the driver from the environment, if requested.
    pub fn from_env() -> Option<Self> {
        let dir = std::env::var_os("BLOATRAIL_SHOT_DIR").map(PathBuf::from)?;
        let scan = std::env::var_os("BLOATRAIL_SHOT_SCAN").map(PathBuf::from);

        // `Request` transitions into its own `Wait`, so waits are not queued.
        let mut queue = vec![Stage::Settle(STARTUP_SETTLE), Stage::Request("idle")];
        if scan.is_some() {
            queue.extend([
                Stage::StartScan,
                Stage::WaitReady,
                Stage::PrepareOverview,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("overview"),
                Stage::PrepareCleanup,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("cleanup"),
                // Exercise the preview and confirmation paths; the preview is
                // a dry run and the dialog is closed without confirming, so
                // nothing on disk changes.
                Stage::RunPreview,
                Stage::WaitReport,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("cleanup-preview"),
                Stage::OpenConfirm,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("confirm"),
                Stage::CloseConfirm,
                Stage::PrepareLargest,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("largest"),
                // Shows whatever history the store holds for the scanned
                // folder; `docs/demo/seed-history.py` gives a fixture a past.
                Stage::PrepareGrowth,
                Stage::Settle(VIEW_SETTLE),
                Stage::Request("growth"),
            ]);
        }
        queue.push(Stage::Close);
        queue.reverse(); // popped from the back

        let (saved_tx, saved_rx) = mpsc::channel();
        Some(ShotDriver {
            dir,
            scan,
            stage: Stage::Done,
            queue,
            waited: 0,
            settle_started: None,
            saved_tx,
            saved_rx,
        })
    }

    fn advance(&mut self) {
        self.stage = self.queue.pop().unwrap_or(Stage::Done);
        self.waited = 0;
    }

    /// Count a frame spent waiting. `true` means the run has waited too long.
    fn stalled(&mut self) -> bool {
        self.waited += 1;
        self.waited > WAIT_LIMIT
    }
}

impl App {
    /// Run one step of the screenshot script. No-op without the env vars.
    pub fn drive_shot(&mut self, ctx: &egui::Context) {
        let Some(mut driver) = self.shot.take() else {
            return;
        };
        // Keep frames flowing; nothing else animates while scripted.
        ctx.request_repaint_after(std::time::Duration::from_millis(30));

        if driver.stage == Stage::Done {
            driver.advance();
        }

        match driver.stage {
            Stage::Settle(duration) => {
                let started = *driver.settle_started.get_or_insert_with(Instant::now);
                if started.elapsed() >= duration {
                    driver.settle_started = None;
                    driver.advance();
                }
            }
            Stage::Request(name) => {
                // The image arrives in a callback after the next frame is
                // rendered, which saves it and wakes the frame loop.
                let path = driver.dir.join(format!("{name}.png"));
                let saved = driver.saved_tx.clone();
                let repaint = ctx.clone();
                ctx.request_screenshot(move |image| {
                    save_png(&image, &path);
                    let _ = saved.send(());
                    repaint.request_repaint();
                });
                driver.stage = Stage::Wait;
            }
            Stage::Wait => {
                if driver.saved_rx.try_recv().is_ok() {
                    driver.advance();
                } else if driver.stalled() {
                    driver.stage = Stage::Close;
                }
            }
            Stage::StartScan => {
                if let Some(path) = &driver.scan {
                    self.path_text = path.display().to_string();
                }
                self.start_scan(ctx);
                driver.advance();
            }
            Stage::WaitReady => {
                if self.bundle().is_some() {
                    driver.advance();
                } else if (!self.is_scanning() && self.error.is_some()) || driver.stalled() {
                    // The scan failed or never finished; close rather than hang.
                    driver.stage = Stage::Close;
                }
            }
            Stage::PrepareOverview => {
                self.view = View::Overview;
                if let Some(bundle) = self.bundle() {
                    let tree = &bundle.scan.tree;
                    self.expanded.insert(tree.root());

                    // Select the largest directory that carries a full
                    // explanation, so the details panel shows the evidence and
                    // the regeneration command rather than an empty state.
                    let target = tree
                        .iter()
                        .filter(|(_, node)| {
                            node.detection.as_ref().is_some_and(|d| {
                                !d.evidence.is_empty() && d.regenerated_by.is_some()
                            })
                        })
                        .max_by_key(|(_, node)| node.total.bytes)
                        .map(|(id, _)| id);

                    if let Some(id) = target {
                        // Expand every ancestor so the selected row is visible.
                        let mut current = tree.node(id).parent;
                        while let Some(parent) = current {
                            self.expanded.insert(parent);
                            current = tree.node(parent).parent;
                        }
                        self.selected_node = Some(id);
                    }
                }
                driver.advance();
            }
            Stage::PrepareCleanup => {
                self.view = View::Cleanup;
                self.selected_node = None;
                if let Some(bundle) = self.bundle() {
                    use bloatrail::analysis::CleanupSafety;
                    self.selected_groups = bundle
                        .plan
                        .groups
                        .iter()
                        .enumerate()
                        .filter(|(_, g)| g.safety == CleanupSafety::Safe && g.is_selectable())
                        .map(|(index, _)| index)
                        .collect();
                }
                driver.advance();
            }
            Stage::RunPreview => {
                self.run_cleanup(ctx, true);
                driver.advance();
            }
            Stage::WaitReport => {
                if !self.cleaning && self.last_report.is_some() {
                    driver.advance();
                } else if !self.cleaning || driver.stalled() {
                    // Nothing was selected, so no report is coming. Skip ahead
                    // rather than waiting for an event that cannot arrive.
                    driver.advance();
                }
            }
            Stage::OpenConfirm => {
                self.confirm_open = true;
                self.confirm_just_opened = true;
                driver.advance();
            }
            Stage::CloseConfirm => {
                self.confirm_open = false;
                driver.advance();
            }
            Stage::PrepareLargest => {
                self.view = View::Largest;
                driver.advance();
            }
            Stage::PrepareGrowth => {
                self.view = View::Growth;
                driver.advance();
            }
            Stage::Close => {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                driver.stage = Stage::Done;
            }
            Stage::Done => {}
        }

        self.shot = Some(driver);
    }
}

fn save_png(image: &egui::ColorImage, path: &std::path::Path) {
    let [width, height] = image.size;
    let mut raw = Vec::with_capacity(width * height * 4);
    for pixel in &image.pixels {
        raw.extend_from_slice(&[pixel.r(), pixel.g(), pixel.b(), pixel.a()]);
    }

    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let Ok(file) = std::fs::File::create(path) else {
        return;
    };

    let mut encoder = png::Encoder::new(std::io::BufWriter::new(file), width as u32, height as u32);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    let Ok(mut writer) = encoder.write_header() else {
        return;
    };
    let _ = writer.write_image_data(&raw);
}
