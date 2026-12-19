//! Raw-TTY interactive event loop and [`TuiLaunchSpec`] entry points for `hexcore-surface-tui`.

use std::io;

use hexcore_ports::surface::{EventStreamPort, SubmissionPort};

use crate::graphics::KITTY_CLEAR_ALL;
use crate::input::parse_input_events;
use crate::tty::{PollReadResult, TerminalGuard};
use crate::{TuiAction, TuiApp, TuiBackend, TuiConfig};

/// Startup parameters passed when launching the interactive raw-TTY TUI loop.
pub struct TuiLaunchSpec<'a> {
    pub cfg: TuiConfig,
    pub workspace_files: Vec<String>,
    pub initial_mode: hexcore_ui::daily_driver::OperatingMode,
    pub initial_phase: &'a str,
    pub initial_prompt: Option<&'a str>,
}

/// Runs the interactive raw-TTY TUI loop over [`SubmissionPort`] and [`EventStreamPort`].
pub fn run_tui<S, E>(cfg: TuiConfig, sub: &mut S, stream: &mut E) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_files(cfg, Vec::new(), sub, stream)
}

/// Runs the interactive raw-TTY TUI loop pre-seeded with `@file` autocomplete paths.
pub fn run_tui_with_files<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_files_and_posture_hook(
        cfg,
        workspace_files,
        hexcore_ui::daily_driver::OperatingMode::Chat,
        None,
        sub,
        stream,
    )
}

/// Runs the interactive raw-TTY TUI loop with `@file` autocomplete paths and initial operating mode (`O(1)`).
pub fn run_tui_with_files_and_posture_hook<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    initial_mode: hexcore_ui::daily_driver::OperatingMode,
    _posture_hook: Option<fn(hexcore_ports::containment::EditPosture)>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_hooks(cfg, workspace_files, initial_mode, "open", sub, stream)
}

/// Runs the interactive raw-TTY TUI loop with initial operating mode and engineering phase (`O(1)`).
pub fn run_tui_with_hooks<S, E>(
    cfg: TuiConfig,
    workspace_files: Vec<String>,
    initial_mode: hexcore_ui::daily_driver::OperatingMode,
    initial_phase: &str,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    run_tui_with_spec(
        TuiLaunchSpec {
            cfg,
            workspace_files,
            initial_mode,
            initial_phase,
            initial_prompt: None,
        },
        sub,
        stream,
    )
}

/// Runs the interactive raw-TTY TUI loop from a [`TuiLaunchSpec`], optionally submitting `initial_prompt` as Turn #1 (`O(1)`).
pub fn run_tui_with_spec<S, E>(
    spec: TuiLaunchSpec<'_>,
    sub: &mut S,
    stream: &mut E,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
{
    let mut guard = TerminalGuard::enter()?;
    run_tui_loop_with(spec, sub, stream, &mut guard)
}

fn run_tui_loop_with<S, E, B>(
    spec: TuiLaunchSpec<'_>,
    sub: &mut S,
    stream: &mut E,
    backend: &mut B,
) -> io::Result<()>
where
    S: SubmissionPort,
    E: EventStreamPort,
    B: TuiBackend,
{
    let mut app = TuiApp::new(spec.cfg);
    app.set_initial_mode(spec.initial_mode);
    app.set_initial_phase(spec.initial_phase);
    if !spec.workspace_files.is_empty() {
        app.store_mut().set_workspace_files(spec.workspace_files);
    }
    if let Some(prompt) = spec.initial_prompt.map(str::trim).filter(|s| !s.is_empty()) {
        app.store_mut().composer_input = prompt.to_owned();
        app.store_mut().submit_composer(sub, None);
    }
    loop {
        app.poll_events(stream, 64);
        app.tick();
        let (w, h) = backend.terminal_size();
        let ansi = app.render_diff_ansi(w, h);
        backend.write_frame(&ansi)?;

        match backend.poll_read(40)? {
            PollReadResult::Timeout => {}
            PollReadResult::Eof => {
                if !app.last_image_placements.is_empty() {
                    backend.write_frame(KITTY_CLEAR_ALL)?;
                }
                break;
            }
            PollReadResult::Bytes(bytes) => {
                for ev in parse_input_events(&bytes) {
                    if app.handle_terminal_event(ev, sub) == TuiAction::Quit {
                        if !app.last_image_placements.is_empty() {
                            backend.write_frame(KITTY_CLEAR_ALL)?;
                        }
                        return Ok(());
                    }
                }
            }
        }
    }
    Ok(())
}
