//! Host-testable selection of HDA analog playback routes.

#[cfg(test)]
#[path = "hda_codec/tests.rs"]
mod tests;

const NODES: usize = 128;
const MAX_CONNECTIONS: usize = 32;

#[derive(Clone, Copy)]
pub struct Connections {
    nodes: [u8; MAX_CONNECTIONS],
    len: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidGraph;

impl Default for Connections {
    fn default() -> Self {
        Self::new()
    }
}

impl Connections {
    pub const fn new() -> Self {
        Self {
            nodes: [0; MAX_CONNECTIONS],
            len: 0,
        }
    }

    pub fn nodes(&self) -> &[u8] {
        &self.nodes[..self.len]
    }

    /// Ranged entries contribute one selector index per expanded node.
    pub fn push(&mut self, endpoint: u16, range: bool) -> Result<(), InvalidGraph> {
        let endpoint = u8::try_from(endpoint)
            .ok()
            .filter(|&node| (2..NODES as u8).contains(&node))
            .ok_or(InvalidGraph)?;
        let first = if range {
            self.nodes().last().copied().ok_or(InvalidGraph)? + 1
        } else {
            endpoint
        };
        if first > endpoint || self.len + usize::from(endpoint - first) >= MAX_CONNECTIONS {
            return Err(InvalidGraph);
        }
        for node in first..=endpoint {
            self.nodes[self.len] = node;
            self.len += 1;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Widget {
    pub caps: u32,
    pub pin: u32,
    pub config: u32,
    pub pcm: bool,
    pub connections: Connections,
}

impl Widget {
    pub const EMPTY: Self = Self {
        caps: 0,
        pin: 0,
        config: u32::MAX,
        pcm: false,
        connections: Connections::new(),
    };

    pub fn kind(self) -> u32 {
        (self.caps >> 20) & 0xf
    }

    fn stereo_analog(self) -> bool {
        self.caps & 0x201 == 1
    }

    fn analog_output(self) -> Option<u32> {
        (self.kind() == 4
            && self.stereo_analog()
            && self.pin & (1 << 4) != 0
            && self.config >> 30 != 1)
            .then_some((self.config >> 20) & 0xf)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Route {
    steps: [(u8, u8); NODES],
    len: usize,
}

impl Route {
    /// From pin to converter, each node paired with its selector index.
    pub fn steps(&self) -> &[(u8, u8)] {
        &self.steps[..self.len]
    }

    pub fn pin(&self) -> u8 {
        self.steps[0].0
    }

    pub fn dac(&self) -> u8 {
        self.steps[self.len - 1].0
    }

    fn compatible(&self, other: &Route) -> bool {
        self.steps().iter().all(|&(node, index)| {
            other
                .steps()
                .iter()
                .all(|&(other_node, other_index)| node != other_node || index == other_index)
        })
    }
}

pub struct Graph {
    pub nodes: [Widget; NODES],
}

impl Default for Graph {
    fn default() -> Self {
        Self::new()
    }
}

impl Graph {
    pub const fn new() -> Self {
        Self {
            nodes: [Widget::EMPTY; NODES],
        }
    }

    fn route(&self, pin: u8) -> Option<Route> {
        // Breadth-first search over at most one visit per node. Save the
        // upstream widget and connection index used to reach each node.
        let mut queue = [0; NODES];
        let mut previous = [None; NODES];
        queue[0] = pin;
        previous[usize::from(pin)] = Some((pin, 0));
        let mut tail = 1;
        for head in 0..NODES {
            if head == tail {
                break;
            }
            let node = queue[head];
            let widget = self.nodes[usize::from(node)];
            if widget.kind() == 0 && widget.pcm && widget.stereo_analog() {
                let mut route = Route {
                    steps: [(0, 0); NODES],
                    len: 1,
                };
                route.steps[0] = (node, 0);
                let mut child = node;
                while child != pin {
                    let (parent, select) = previous[usize::from(child)]?;
                    route.steps[route.len] = (parent, select);
                    route.len += 1;
                    child = parent;
                }
                route.steps[..route.len].reverse();
                return Some(route);
            }
            if node != pin && (!matches!(widget.kind(), 2 | 3) || !widget.stereo_analog()) {
                continue;
            }
            for (index, &next) in widget.connections.nodes().iter().enumerate() {
                if previous[usize::from(next)].is_none() {
                    previous[usize::from(next)] = Some((node, index as u8));
                    queue[tail] = next;
                    tail += 1;
                }
            }
        }
        None
    }

    fn output(&self, kind: u32, existing: Option<Route>) -> Option<Route> {
        self.nodes.iter().enumerate().find_map(|(nid, node)| {
            if node.analog_output() != Some(kind) {
                return None;
            }
            let route = self.route(nid as u8)?;
            existing
                .is_none_or(|other| other.compatible(&route))
                .then_some(route)
        })
    }

    /// Headphone (or line out), plus one compatible speaker if declared.
    pub fn routes(&self) -> [Option<Route>; 2] {
        let primary = self.output(2, None).or_else(|| self.output(0, None));
        [primary, self.output(1, primary)]
    }
}

// 48,000 stereo S16 frames/s = 192,000 bytes/s. Two 200 ms windows
// and two 4 KiB guards require 84,992 bytes. Use 28 pages for a
// 597 ms lap, with margin below the half-lap cursor limit and space
// for the three controller pages inside the VT-d service grant.
pub const RING_BYTES: usize = 112 * 1024;
pub const DMA_PAGES: usize = 3 + RING_BYTES / 4096;
/// Also bounds the FIFO size the controller may advertise. Keep one lead
/// on both sides, so clearing consumed bytes and publishing new samples
/// cannot touch the FIFO's window or the next traversal of the ring.
pub const LEAD_BYTES: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    Full,
    Invalid,
    Position,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    Progress {
        from: usize,
        bytes: usize,
        underrun: bool,
    },
    Resync,
}

#[derive(Clone, Copy)]
pub struct Ring {
    position: usize,
    written: usize,
    starved: bool,
    pub running: bool,
}

impl Default for Ring {
    fn default() -> Self {
        Self::new()
    }
}

impl Ring {
    pub const fn new() -> Self {
        Self {
            position: 0,
            written: 0,
            starved: false,
            running: false,
        }
    }

    /// Return the consumed range to clear. After a long gap the position
    /// is still checked, but its distance from the last sample is unknown.
    pub fn observe(&mut self, next: usize, late: bool) -> Result<Observation, RingError> {
        if next >= RING_BYTES || !next.is_multiple_of(4) {
            return Err(RingError::Position);
        }
        if late {
            return Ok(Observation::Resync);
        }
        let bytes = (next + RING_BYTES - self.position) % RING_BYTES;
        if bytes >= RING_BYTES / 2 {
            return Err(RingError::Position);
        }
        let from = self.position;
        let underrun = bytes > self.written && !self.starved;
        self.starved |= underrun;
        self.position = next;
        self.written = self.written.saturating_sub(bytes);
        Ok(Observation::Progress {
            from,
            bytes,
            underrun,
        })
    }

    /// Call after the controller has been reset and restarted on zeroed DMA.
    pub fn restart_on_silence(&mut self) -> bool {
        let underrun = !self.starved;
        *self = Self {
            running: true,
            starved: true,
            ..Self::new()
        };
        underrun
    }

    pub fn reserve(&mut self, bytes: usize) -> Result<usize, RingError> {
        if bytes == 0 || bytes > crate::sound_protocol::PERIOD_BYTES || !bytes.is_multiple_of(4) {
            return Err(RingError::Invalid);
        }
        let start = if self.running {
            self.written.max(LEAD_BYTES)
        } else {
            self.written
        };
        if start + bytes > RING_BYTES - LEAD_BYTES {
            return Err(RingError::Full);
        }
        self.written = start + bytes;
        self.starved = false;
        Ok((self.position + start) % RING_BYTES)
    }
}
