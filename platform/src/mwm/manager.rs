use super::{scene, terminal, Desktop};
use crate::Client;
use std::process::{Command, Stdio};

pub struct Manager {
    client: Client,
    generation: u64,
    sequence: u64,
}
impl Manager {
    pub fn start(generation: u64) -> Result<Self, String> {
        use absd_runtime::{fsd, process};
        let old = process::deny_spawn_to_children(true);
        process::omit_diagnostics_next_child();
        fsd::set_next_child(fsd::ChildFs::None);
        let child = Command::new("/bin/mwm")
            .arg("--scene-worker-v0")
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn();
        fsd::cancel_next_child();
        process::cancel_omit_diagnostics_next_child();
        process::deny_spawn_to_children(old);
        let child = match child {
            Ok(child) => child,
            Err(error) => return Err(error.to_string()),
        };
        Ok(Self {
            client: Client(child),
            generation,
            sequence: 0,
        })
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.client.0.try_wait(), Ok(None))
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn plan(
        &mut self,
        desktop: &Desktop,
        dirty: u8,
        full: bool,
        interrupt: bool,
    ) -> Option<Vec<(usize, bool)>> {
        let visible = (0..3).fold(0u8, |m, i| m | ((desktop.visible(i) as u8) << i));
        if !full && dirty & visible == 0 && !interrupt {
            return Some(vec![]);
        }
        self.sequence = self.sequence.checked_add(1)?;
        let frame = scene::frame(
            self.generation,
            self.sequence,
            visible,
            dirty,
            desktop.focused(),
            full,
            std::array::from_fn(|i| desktop.window(i)),
        );
        let start = absd_runtime::ticks();
        let mut pending = if interrupt { &frame[..12] } else { &frame[..] };
        let mut reply = Vec::new();
        while self.alive() && absd_runtime::ticks().saturating_sub(start) < 2000 {
            if !pending.is_empty() {
                match terminal::write_shell(&mut self.client.0, pending) {
                    Ok(n) => pending = pending.get(n..)?,
                    Err(-11) => {}
                    _ => return None,
                }
                if interrupt && pending.is_empty() {
                    self.client.0.kill().ok()?;
                    return None;
                }
            } else {
                reply.extend(terminal::read_shell(&mut self.client.0).ok()?);
                if reply.len() >= 24 {
                    return scene::accept(&frame, &reply);
                }
            }
            absd_runtime::sleep_ticks(1);
        }
        None
    }
}
