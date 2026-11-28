use absd_abi::syscall::Outcome;

pub const JOB_WAIT_TICKS: u64 = 1;

#[derive(Clone, Copy)]
pub struct Job<C, P> {
    pub number: u64,
    pub child: C,
    pub output: Option<P>,
    pub outcome: Option<Outcome>,
}

impl<C: Copy, P: Copy> Job<C, P> {
    pub fn new(number: u64, child: C, output: P) -> Self {
        Self {
            number,
            child,
            output: Some(output),
            outcome: None,
        }
    }
}

pub trait JobIo {
    type Child: Copy;
    type Pipe: Copy;

    fn read(&mut self, pipe: Self::Pipe, bytes: &mut [u8]) -> Result<Option<usize>, i64>;
    fn wait(&mut self, child: Self::Child, ticks: u64) -> Result<Option<Outcome>, i64>;
    fn kill(&mut self, child: Self::Child);
    fn close_pipe(&mut self, pipe: Self::Pipe);
    fn close_child(&mut self, child: Self::Child);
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
    if let Some(pipe) = job.output {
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
                io.close_pipe(pipe);
                job.output = None;
                io.kill(job.child);
                return JobEvent::OutputFailed(error);
            }
        }
    }
    if job.outcome.is_none() {
        match io.wait(job.child, JOB_WAIT_TICKS) {
            Ok(Some(outcome)) => job.outcome = Some(outcome),
            Ok(None) => {}
            Err(error) => {
                if let Some(pipe) = job.output {
                    io.close_pipe(pipe);
                    job.output = None;
                }
                io.kill(job.child);
                io.close_child(job.child);
                return JobEvent::WaitFailed(error);
            }
        }
    }
    if job.output.is_none()
        && let Some(outcome) = job.outcome
    {
        return JobEvent::Finished(outcome);
    }
    JobEvent::Progress
}
