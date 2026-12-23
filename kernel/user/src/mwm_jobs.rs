use absd_abi::syscall::Outcome;

pub const JOB_WAIT_TICKS: u64 = 1;
#[cfg_attr(test, allow(dead_code))]
pub const JOBS_UNREAPED_STATUS: i32 = 92;

#[derive(Clone, Copy)]
pub struct Job<C, P> {
    pub number: u64,
    pub child: C,
    pub output: Option<P>,
    pub outcome: Option<Outcome>,
    stopping: bool,
    parent_writer: Option<P>,
}

impl<C: Copy, P: Copy> Job<C, P> {
    pub fn new(number: u64, child: C, output: P) -> Self {
        Self {
            number,
            child,
            output: Some(output),
            outcome: None,
            stopping: false,
            parent_writer: None,
        }
    }

    pub fn stop_after_setup_failure(&mut self, writer: P) {
        self.parent_writer = Some(writer);
        self.request_stop();
    }

    pub fn request_stop(&mut self) {
        self.stopping = true;
    }

    /// Release the terminal's copies at exit without settling the child.
    pub fn release_io(&mut self, mut close: impl FnMut(P) -> bool) -> bool {
        self.output.take_if(|pipe| close(*pipe));
        self.parent_writer.take_if(|pipe| close(*pipe));
        self.output.is_none() && self.parent_writer.is_none()
    }
}

pub trait JobIo {
    type Child: Copy;
    type Pipe: Copy;

    fn read(&mut self, pipe: Self::Pipe, bytes: &mut [u8]) -> Result<Option<usize>, i64>;
    fn wait(&mut self, child: Self::Child, ticks: u64) -> Result<Option<Outcome>, i64>;
    fn kill(&mut self, child: Self::Child);
    fn close_pipe(&mut self, pipe: Self::Pipe);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JobEvent {
    Progress,
    OutputFailed(i64),
    Finished(Outcome),
    WaitFailed(i64),
}

pub fn poll_job<C: Copy, P: Copy>(
    job: &mut Job<C, P>,
    io: &mut impl JobIo<Child = C, Pipe = P>,
    mut output: impl FnMut(&[u8]),
) -> JobEvent {
    if !job.stopping
        && let Some(pipe) = job.output
    {
        let mut bytes = [0; 256];
        match io.read(pipe, &mut bytes) {
            Ok(Some(0)) => {
                io.close_pipe(pipe);
                job.output = None;
            }
            Ok(Some(count)) => {
                output(&bytes[..count]);
            }
            Ok(None) => {}
            Err(error) => {
                job.stopping = true;
                if job.outcome.is_none() {
                    io.kill(job.child);
                }
                return JobEvent::OutputFailed(error);
            }
        }
    }
    if job.outcome.is_none() {
        if job.stopping {
            io.kill(job.child);
        }
        match io.wait(job.child, JOB_WAIT_TICKS) {
            Ok(Some(outcome)) => job.outcome = Some(outcome),
            Ok(None) => {}
            Err(error) if !job.stopping => {
                job.stopping = true;
                io.kill(job.child);
                return JobEvent::WaitFailed(error);
            }
            Err(_) => {}
        }
    }
    if let Some(outcome) = job.outcome {
        if job.stopping {
            job.release_io(|pipe| {
                io.close_pipe(pipe);
                true
            });
        }
        if job.output.is_none() {
            return JobEvent::Finished(outcome);
        }
    }
    JobEvent::Progress
}
