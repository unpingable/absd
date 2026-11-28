//! Records that name a frame state only what that frame was drawn from.
//!
//! A client may process input while an already-drawn frame is still being
//! transmitted. That input belongs to the next frame, so every value a frame
//! record carries is captured when the pixels are drawn, never after the send.

use core::fmt;

/// Operator state as rendered into one frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperatorState {
    pub redraws: u64,
    pub epoch: u64,
}

pub trait FrameClient {
    /// The operator state a frame drawn now would show; `None` for clients
    /// without operator state.
    fn operator_state(&self) -> Option<OperatorState>;
    /// Draw the frame from exactly `tick` and `state`; return its pixel hash.
    fn render(&mut self, tick: u64, state: Option<OperatorState>) -> u64;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Record {
    Frame {
        session: u64,
        sequence: u64,
        hash: u64,
        tick: u64,
    },
    Operator {
        sequence: u64,
        redraws: u64,
        epoch: u64,
    },
}

impl fmt::Display for Record {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::Frame {
                session,
                sequence,
                hash,
                tick,
            } => writeln!(
                f,
                "MWM SESSION FRAME session={session} sequence={sequence} hash={hash} tick={tick}"
            ),
            Self::Operator {
                sequence,
                redraws,
                epoch,
            } => writeln!(
                f,
                "MWM SESSION OPERATOR sequence={sequence} redraw={redraws} epoch={epoch}"
            ),
        }
    }
}

/// Draw one frame, transmit it with its draw tick (the client may process
/// input meanwhile), then emit the records naming it from the draw-time capture.
pub fn present<C: FrameClient, E>(
    client: &mut C,
    session: u64,
    sequence: u64,
    mut now: impl FnMut() -> u64,
    send: impl FnOnce(&mut C, u64) -> Result<(), E>,
    mut emit: impl FnMut(Record) -> Result<(), E>,
) -> Result<(), E> {
    let tick = now();
    let state = client.operator_state();
    let hash = client.render(tick, state);
    send(client, tick)?;
    emit(Record::Frame {
        session,
        sequence,
        hash,
        tick,
    })?;
    if let Some(state) = state {
        emit(Record::Operator {
            sequence,
            redraws: state.redraws,
            epoch: state.epoch,
        })?;
    }
    Ok(())
}
